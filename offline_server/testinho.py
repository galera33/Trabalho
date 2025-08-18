from fastapi import FastAPI, Request, Body
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from hashlib import sha256
import base64
import os
import qrcode
from io import BytesIO
import datetime
from datetime import UTC
import json
import re
from pathlib import Path
import socket
from pydantic import BaseModel
from typing import Optional
import requests
from config import (
    SECRET_KEY, 
    ARQUIVO_JSON, 
    REGISTRO_JSON,
    BASE_DIR,
    API_BASE_URL,
    API_TOKEN
)

app = FastAPI()

# Configuração CORS para aceitar requisições do React Native
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "*",  # Em produção, especifique domínios específicos
        "http://192.168.0.34:8000",
        "https://192.168.0.34:8000",
        "http://localhost:8000",
        "https://localhost:8000",
        "http://localhost:3000",
        "http://localhost:8081",  # Expo dev server
        "http://192.168.0.0/16",  # Range de IPs locais
        "https://192.168.0.0/16",  # Range de IPs locais
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=[
        "*",
        "Content-Type",
        "Accept",
        "User-Agent",
        "Cache-Control",
        "Pragma",
        "Origin",
        "Authorization",
    ],
)

# Configuração de templates e arquivos estáticos
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
templates.env.globals.update(now=datetime.datetime.now)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

# Modelos Pydantic para validação
class CadastroModel(BaseModel):
    cpf: str
    nome: str
    email: str
    celular: str
    data_cadastro: Optional[str] = None

class QRCodeModel(BaseModel):
    qr_data: str

class CPFModel(BaseModel):
    cpf: str

class AtividadeModel(BaseModel):
    cpf: str
    atividade: str

# Funções auxiliares
def carregar_registros():
    if REGISTRO_JSON.exists():
        with open(REGISTRO_JSON, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return []
    return []

def salvar_registro(cpf: str):
    registros = carregar_registros()
    novo_registro = {
        "cpf": cpf,
        "data_hora": datetime.datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    }
    registros.append(novo_registro)
    with open(REGISTRO_JSON, "w", encoding="utf-8") as f:
        json.dump(registros, f, ensure_ascii=False, indent=4)

def carregar_dados():
    if ARQUIVO_JSON.exists():
        with open(ARQUIVO_JSON, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return []
    return []

def salvar_dados(dados: list):
    with open(ARQUIVO_JSON, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=4)

def decrypt_cpf(encrypted_base64: str) -> str:
    try:
        raw = base64.b64decode(encrypted_base64)
        if len(raw) < 17:
            raise ValueError("Base64 inválido ou muito curto")

        iv = raw[:16]
        ct_b64_ascii = raw[16:]
        ciphertext = base64.b64decode(ct_b64_ascii)

        key_hex = sha256(SECRET_KEY.encode('utf-8')).hexdigest()
        key = key_hex[:32].encode('ascii')

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(128).unpadder()
        data = unpadder.update(padded) + unpadder.finalize()

        return data.decode('utf-8')
    except Exception as e:
        raise ValueError(f"Falha na descriptografia: {str(e)}")

def encrypt_cpf(cpf: str) -> str:
    try:
        iv = os.urandom(16)
        key_hex = sha256(SECRET_KEY.encode('utf-8')).hexdigest()
        key = key_hex[:32].encode('ascii')
        
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(cpf.encode('utf-8')) + padder.finalize()
        
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        
        ct_b64 = base64.b64encode(ciphertext).decode('ascii')
        combined = iv + ct_b64.encode('ascii')
        return base64.b64encode(combined).decode('ascii')
    except Exception as e:
        raise ValueError(f"Falha na criptografia: {str(e)}")

def formatar_cpf(cpf: str) -> str:
    """Formata o CPF no padrão 000.000.000-00"""
    cpf = re.sub(r'\D', '', cpf)
    return f"{cpf[:3]}.{cpf[3:6]}.{cpf[6:9]}-{cpf[9:11]}" if len(cpf) == 11 else cpf

def formatar_celular(celular: str) -> str:
    """Formata o celular no padrão (00) 00000-0000"""
    celular = re.sub(r'\D', '', celular)
    if len(celular) == 11:
        return f"({celular[:2]}) {celular[2:7]}-{celular[7:11]}"
    elif len(celular) == 10:
        return f"({celular[:2]}) {celular[2:6]}-{celular[6:10]}"
    return celular

def validar_email(email: str) -> bool:
    """Valida o formato do email"""
    return bool(re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email))

def verificar_cpf_api(cpf: str) -> dict:
    """Verifica status do CPF na API de terceiros"""
    try:
        cpf_formatado = formatar_cpf(cpf)
        
        response = requests.post(
            f"{API_BASE_URL}/evento/cpf-status",
            json={"cpf": cpf_formatado},
            headers={
                "Content-Type": "application/json",
                "Token": API_TOKEN
            },
            timeout=10
        )
        
        if response.status_code == 200:
            return {
                "success": True,
                "data": response.json(),
                "status_code": response.status_code
            }
        else:
            return {
                "success": False,
                "error": response.text,
                "status_code": response.status_code
            }
            
    except requests.exceptions.RequestException as e:
        return {
            "success": False,
            "error": str(e),
            "status_code": 500
        }

def cadastrar_usuario_api(usuario: dict) -> dict:
    """Cadastra usuário na API de terceiros"""
    try:
        payload = {
            "nome": usuario["nome"],
            "email": usuario["email"],
            "cpf": formatar_cpf(usuario["cpf"]),
            "celular": formatar_celular(usuario["celular"])
        }
        
        response = requests.post(
            f"{API_BASE_URL}/evento/pre-cadastro",
            json=payload,
            headers={
                "Content-Type": "application/json",
                "Token": API_TOKEN
            },
            timeout=15
        )
        
        if response.status_code == 200:
            return {
                "success": True,
                "data": response.json(),
                "status_code": response.status_code
            }
        else:
            return {
                "success": False,
                "error": response.text,
                "status_code": response.status_code
            }
            
    except requests.exceptions.RequestException as e:
        return {
            "success": False,
            "error": str(e),
            "status_code": 500
        }

def registrar_atividade_api(cpf: str, atividade: str) -> dict:
    """Registra atividade na API de terceiros"""
    try:
        response = requests.post(
            f"{API_BASE_URL}/evento/atividade",
            json={
                "cpf": formatar_cpf(cpf),
                "atividade": atividade
            },
            headers={
                "Content-Type": "application/json",
                "Token": API_TOKEN
            },
            timeout=10
        )
        
        if response.status_code == 200:
            return {
                "success": True,
                "data": response.json(),
                "status_code": response.status_code
            }
        else:
            return {
                "success": False,
                "error": response.text,
                "status_code": response.status_code
            }
            
    except requests.exceptions.RequestException as e:
        return {
            "success": False,
            "error": str(e),
            "status_code": 500
        }

# Rotas
@app.get("/", response_class=HTMLResponse)
async def main_page(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

@app.get("/cadastro", response_class=HTMLResponse)
async def form_page(request: Request):
    return templates.TemplateResponse("cadastro.html", {"request": request})

@app.post("/cadastrar")
async def cadastrar(usuario: CadastroModel, request: Request):
    # Validação do CPF
    if not re.match(r'^\d{11}$', usuario.cpf):
        return JSONResponse(
            status_code=400,
            content={
                "error": "CPF inválido",
                "message": "CPF deve conter exatamente 11 dígitos numéricos"
            }
        )
    
    # Validação do email
    if not validar_email(usuario.email):
        return JSONResponse(
            status_code=400,
            content={
                "error": "Email inválido",
                "message": "Formato de email inválido. Use: usuario@provedor.com"
            }
        )
    
    # Validação do celular
    celular_limpo = re.sub(r'\D', '', usuario.celular)
    if len(celular_limpo) < 10:
        return JSONResponse(
            status_code=400,
            content={
                "error": "Celular inválido",
                "message": "Número inválido! Digite DDD + número (10 ou 11 dígitos)"
            }
        )
    
    # Verifica se CPF já está cadastrado localmente
    dados = carregar_dados()
    if any(u['cpf'] == usuario.cpf for u in dados):
        return JSONResponse(
            status_code=400,
            content={
                "error": "CPF já cadastrado",
                "message": "Este CPF já está registrado em nosso sistema"
            }
        )
    
    # Se data não foi enviada, usa a atual
    if usuario.data_cadastro is None:
        usuario.data_cadastro = datetime.datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    
    # Cadastra na API de terceiros
    cadastro_api = cadastrar_usuario_api(usuario.dict())
    
    if not cadastro_api["success"]:
        return JSONResponse(
            status_code=cadastro_api["status_code"],
            content={
                "error": "Erro no cadastro externo",
                "message": cadastro_api["error"],
                "api_response": cadastro_api
            }
        )
    
    # Salva localmente
    novo_usuario = usuario.dict()
    dados.append(novo_usuario)
    salvar_dados(dados)
    
    return {
        "status": "success",
        "message": "Cadastro realizado com sucesso",
        "data": novo_usuario,
        "api_response": cadastro_api["data"]
    }

@app.get("/camera", response_class=HTMLResponse)
async def camera_page(request: Request):
    return templates.TemplateResponse("camera.html", {"request": request})

@app.post("/process-qrcode")
async def process_qrcode(qr_data: QRCodeModel):
    try:
        cpf = decrypt_cpf(qr_data.qr_data)
        
        if not re.match(r'^\d{11}$', cpf):
            return JSONResponse(
                status_code=400,
                content={"success": False, "error": "CPF inválido no QR Code"}
            )
        
        # Verifica na API de terceiros
        verif_api = verificar_cpf_api(cpf)
        
        if not verif_api["success"]:
            return JSONResponse(
                status_code=verif_api["status_code"],
                content={
                    "success": False,
                    "error": "Erro na verificação externa",
                    "api_error": verif_api["error"]
                }
            )
        
        # Salva registro local
        salvar_registro(cpf)
        
        return {
            "success": True,
            "cpf": cpf,
            "api_response": verif_api["data"]
        }
        
    except Exception as e:
        return JSONResponse(
            status_code=400,
            content={"success": False, "error": str(e)}
        )

@app.get("/gerar-qrcode", response_class=HTMLResponse)
async def gerar_qrcode_page(request: Request):
    return templates.TemplateResponse("gerar_qrcode.html", {"request": request})

@app.post("/gerar-qrcode")
async def gerar_qrcode(cpf_data: CPFModel):
    try:
        cpf = cpf_data.cpf
        if not re.match(r'^\d{11}$', cpf):
            raise ValueError("CPF deve conter exatamente 11 dígitos numéricos")
        
        encrypted_cpf = encrypt_cpf(cpf)
        
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=4,
        )
        qr.add_data(encrypted_cpf)
        qr.make(fit=True)
        
        img = qr.make_image(fill_color="black", back_color="white")
        buffered = BytesIO()
        img.save(buffered, format="PNG")
        img_str = "data:image/png;base64," + base64.b64encode(buffered.getvalue()).decode()
        
        return {
            "success": True,
            "qrcode": img_str,
            "encrypted_cpf": encrypted_cpf
        }
    except Exception as e:
        return JSONResponse(
            status_code=400,
            content={"success": False, "error": str(e)}
        )

@app.post("/registrar-atividade")
async def registrar_atividade(atividade: AtividadeModel):
    try:
        cpf = atividade.cpf
        if not re.match(r'^\d{11}$', cpf):
            return JSONResponse(
                status_code=400,
                content={"success": False, "error": "CPF inválido"}
            )
        
        # Verifica atividade válida
        if atividade.atividade.lower() not in ["skyline", "theone"]:
            return JSONResponse(
                status_code=400,
                content={"success": False, "error": "Atividade inválida. Use 'skyline' ou 'theone'"}
            )
        
        # Registra na API de terceiros
        atividade_api = registrar_atividade_api(cpf, atividade.atividade.lower())
        
        if not atividade_api["success"]:
            return JSONResponse(
                status_code=atividade_api["status_code"],
                content={
                    "success": False,
                    "error": "Erro no registro de atividade externa",
                    "api_error": atividade_api["error"]
                }
            )
        
        # Salva registro local
        salvar_registro(cpf)
        
        return {
            "success": True,
            "message": "Atividade registrada com sucesso",
            "api_response": atividade_api["data"]
        }
        
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"success": False, "error": str(e)}
        )

@app.get("/registros", response_class=HTMLResponse)
async def ver_registros(request: Request):
    registros = carregar_registros()
    return templates.TemplateResponse("registros.html", {
        "request": request,
        "registros": registros
    })

@app.get("/static/img/{image_name}")
async def get_image(image_name: str):
    image_path = BASE_DIR / "static" / "img" / image_name
    if image_path.exists():
        return FileResponse(image_path)
    return JSONResponse(status_code=404, content={"message": "Imagem não encontrada"})

if __name__ == "__main__":
    import uvicorn
    
    try:
        # Obtém o IP local
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
        
        print(f"\n{'='*50}")
        print(f"{' SERVIDOR HTTP INICIADO ':=^50}")
        print(f"{'='*50}")
        print(f"\nAcesse:")
        print(f"Local:     http://localhost:8000")
        print(f"Rede:      http://{local_ip}:8000")
        print(f"\n{'='*50}\n")
        
        # RODA SEM SSL - APENAS PARA TESTE
        uvicorn.run(
            app, 
            host="0.0.0.0", 
            port=8000
            # SEM SSL - APENAS PARA TESTE
        )
    except PermissionError:
        print("\nERRO: Permissão negada. Verifique se a porta 8000 está disponível.")
    except Exception as e:
        print(f"\nERRO: {str(e)}")
    finally:
        print("\nServidor encerrado.")