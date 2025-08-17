from fastapi import FastAPI, Request, Form, Response
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from hashlib import sha256
import base64
import os
import qrcode
from io import BytesIO
from datetime import datetime
import json
import re

app = FastAPI()

# Configurações
ARQUIVO_JSON = "dados.json"
REGISTRO_JSON = "registro.json"
SECRET_KEY = "SUA_CHAVE_SECRETA_AQUI"  # Substitua pela sua chave secreta

# Funções para dados
def carregar_registros():
    if os.path.exists(REGISTRO_JSON):
        with open(REGISTRO_JSON, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return []
    return []

def salvar_registro(cpf):
    registros = carregar_registros()
    novo_registro = {
        "cpf": cpf,
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    registros.append(novo_registro)
    with open(REGISTRO_JSON, "w", encoding="utf-8") as f:
        json.dump(registros, f, ensure_ascii=False, indent=4)

def carregar_dados():
    if os.path.exists(ARQUIVO_JSON):
        with open(ARQUIVO_JSON, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return []
    return []

def salvar_dados(lista):
    with open(ARQUIVO_JSON, "w", encoding="utf-8") as f:
        json.dump(lista, f, ensure_ascii=False, indent=4)

# Funções de criptografia
def decrypt_cpf(encrypted_base64: str, secret: str) -> str:
    try:
        raw = base64.b64decode(encrypted_base64)
        if len(raw) < 17:
            raise ValueError("Base64 inválido ou muito curto")

        iv = raw[:16]
        ct_b64_ascii = raw[16:]
        ciphertext = base64.b64decode(ct_b64_ascii)

        key_hex = sha256(secret.encode('utf-8')).hexdigest()
        key = key_hex[:32].encode('ascii')

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(128).unpadder()
        data = unpadder.update(padded) + unpadder.finalize()

        return data.decode('utf-8')
    except Exception as e:
        raise ValueError(f"Falha na descriptografia: {str(e)}")

def encrypt_cpf(cpf: str, secret: str) -> str:
    try:
        iv = os.urandom(16)
        key_hex = sha256(secret.encode('utf-8')).hexdigest()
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

# Página principal
@app.get("/", response_class=HTMLResponse)
def main_page(request: Request):
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
        <title>Sistema de Cadastro</title>
        <style>
            * {
                box-sizing: border-box;
                -webkit-tap-highlight-color: transparent;
            }
            body {
                background-color: #121212;
                font-family: 'Roboto', Arial, sans-serif;
                margin: 0;
                padding: 0;
                touch-action: manipulation;
            }
            .main-container {
                max-width: 100%;
                padding: 20px;
            }
            .logo-container {
                text-align: center;
                margin: 20px 0;
            }
            .logo {
                max-height: 120px;
                max-width: 100%;
            }
            h1 {
                text-align: center;
                color: #ffffff;
                margin-bottom: 30px;
                font-size: 1.8rem;
            }
            .options-grid {
                display: grid;
                grid-template-columns: 1fr;
                gap: 15px;
                padding: 10px;
            }
            .option-card {
                background: #1e1e1e;
                border-radius: 12px;
                padding: 20px;
                text-align: center;
                box-shadow: 0 4px 8px rgba(0,0,0,0.2);
                transition: transform 0.2s;
            }
            .option-card:active {
                transform: scale(0.98);
            }
            .option-icon {
                font-size: 2.5rem;
                color: #4CAF50;
                margin-bottom: 10px;
            }
            .option-title {
                font-weight: bold;
                color: #ffffff;
                font-size: 1.2rem;
                margin-bottom: 10px;
            }
            .option-btn {
                display: inline-block;
                background-color: #4CAF50;
                color: white;
                padding: 12px 24px;
                border-radius: 25px;
                text-decoration: none;
                font-weight: bold;
                font-size: 1rem;
                width: 100%;
            }
            @media (min-width: 768px) {
                .options-grid {
                    grid-template-columns: 1fr 1fr;
                }
                .logo {
                    max-height: 150px;
                }
            }
        </style>
        <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0-beta3/css/all.min.css">
        <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
    </head>
    <body>
        <div class="main-container">
            <div class="logo-container">
                <img src="/PIC.png" alt="Logo da Empresa" class="logo">
            </div>
            <h1>Sistema de Cadastro</h1>
            
            <div class="options-grid">
                <div class="option-card">
                    <div class="option-icon"><i class="fas fa-user-plus"></i></div>
                    <div class="option-title">Cadastrar Usuário</div>
                    <a href="/cadastro" class="option-btn">Acessar</a>
                </div>
                <div class="option-card">
                    <div class="option-icon"><i class="fas fa-qrcode"></i></div>
                    <div class="option-title">Ler QR Code</div>
                    <a href="/camera" class="option-btn">Acessar</a>
                </div>
                <div class="option-card">
                    <div class="option-icon"><i class="fas fa-barcode"></i></div>
                    <div class="option-title">Gerar QR Code</div>
                    <a href="/gerar-qrcode" class="option-btn">Acessar</a>
                </div>
                <div class="option-card">
                    <div class="option-icon"><i class="fas fa-history"></i></div>
                    <div class="option-title">Ver Registros</div>
                    <a href="/registros" class="option-btn">Acessar</a>
                </div>
            </div>
        </div>
    </body>
    </html>
    """

# Página de cadastro (mantida similar à original)
@app.get("/cadastro", response_class=HTMLResponse)
def form_page():
    return """
    <html>
        <head>
            <title>Cadastro de Usuário</title>
            <style>
                body {
                    background-color: black;
                    font-family: Arial, sans-serif;
                    margin: 0;
                    padding: 20px;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                    min-height: 100vh;
                }
                
                .form-container {
                    background-color: white;
                    border-radius: 8px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                    width: 100%;
                    max-width: 500px;
                    padding: 30px;
                }
                
                .logo-container {
                    text-align: center;
                    margin-bottom: 20px;
                }
                
                .logo {
                    max-height: 200px;
                }
                
                h2 {
                    text-align: center;
                    color: #333;
                    margin-bottom: 20px;
                }
                
                .form-group {
                    margin-bottom: 15px;
                }
                
                label {
                    display: block;
                    margin-bottom: 5px;
                    font-weight: bold;
                    color: #555;
                }
                
                input[type="text"],
                input[type="email"] {
                    width: 100%;
                    padding: 10px;
                    border: 1px solid #ddd;
                    border-radius: 4px;
                    font-size: 16px;
                    box-sizing: border-box;
                }
                
                button {
                    background-color: #4CAF50;
                    color: white;
                    border: none;
                    padding: 12px 20px;
                    border-radius: 4px;
                    cursor: pointer;
                    width: 100%;
                    font-size: 16px;
                    font-weight: bold;
                    transition: background-color 0.3s;
                    margin-top: 10px;
                }
                
                button:hover {
                    background-color: #45a049;
                }
                
                .back-btn {
                    display: block;
                    text-align: center;
                    margin-top: 20px;
                    color: #4CAF50;
                    text-decoration: none;
                    font-weight: bold;
                }
            </style>
        </head>
        <body>
            <div class="form-container">
                <div class="logo-container">
                    <img src="/PIC.png" alt="Logo da Empresa" class="logo">
                </div>
                <h2>Cadastro de Usuário</h2>
                
                <form action="/cadastrar" method="post">
                    <div class="form-group">
                        <label for="cpf">CPF:</label>
                        <input type="text" id="cpf" name="cpf" required pattern="\d{11}" title="11 dígitos numéricos">
                    </div>
                    
                    <div class="form-group">
                        <label for="nome">Nome Completo:</label>
                        <input type="text" id="nome" name="nome" required>
                    </div>
                    
                    <div class="form-group">
                        <label for="email">E-mail:</label>
                        <input type="email" id="email" name="email" required>
                    </div>
                    
                    <div class="form-group">
                        <label for="celular">Celular:</label>
                        <input type="text" id="celular" name="celular" required>
                    </div>
                    
                    <button type="submit">Cadastrar</button>
                </form>
                
                <a href="/" class="back-btn">Voltar ao menu</a>
            </div>
            
            <script>
                // Máscara para CPF
                document.getElementById('cpf').addEventListener('input', function(e) {
                    this.value = this.value.replace(/\D/g, '');
                    if(this.value.length > 11) {
                        this.value = this.value.slice(0, 11);
                    }
                });
                
                // Máscara para celular
                document.getElementById('celular').addEventListener('input', function(e) {
                    this.value = this.value.replace(/\D/g, '');
                });
            </script>
        </body>
    </html>
    """

@app.post("/cadastrar", response_class=HTMLResponse)
def cadastrar(
    cpf: str = Form(...),
    nome: str = Form(...),
    email: str = Form(...),
    celular: str = Form(...)
):
    # Validação do CPF
    if not re.match(r'^\d{11}$', cpf):
        return """
        <html>
            <head>
                <style>
                    body {
                        background-color: #f5f5f5;
                        font-family: Arial, sans-serif;
                        margin: 0;
                        padding: 20px;
                        display: flex;
                        justify-content: center;
                        align-items: center;
                        min-height: 100vh;
                    }
                    
                    .error-container {
                        background-color: #f8d7da;
                        color: #721c24;
                        padding: 30px;
                        border-radius: 8px;
                        box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                        width: 100%;
                        max-width: 500px;
                        text-align: center;
                    }
                    
                    .logo {
                        max-height: 80px;
                        margin-bottom: 20px;
                    }
                    
                    .back-btn {
                        display: inline-block;
                        margin-top: 20px;
                        color: #4CAF50;
                        text-decoration: none;
                        font-weight: bold;
                    }
                </style>
            </head>
            <body>
                <div class="error-container">
                    <img src="/PIC.png" alt="Logo da Empresa" class="logo">
                    <h3>Erro no Cadastro</h3>
                    <p>CPF deve conter exatamente 11 dígitos numéricos</p>
                    <a href="/cadastro" class="back-btn">Voltar ao formulário</a>
                </div>
            </body>
        </html>
        """
    
    # Carrega dados existentes
    dados = carregar_dados()
    
    # Verifica se CPF já existe
    if any(usuario['cpf'] == cpf for usuario in dados):
        return """
        <html>
            <head>
                <style>
                    body {
                        background-color: #f5f5f5;
                        font-family: Arial, sans-serif;
                        margin: 0;
                        padding: 20px;
                        display: flex;
                        justify-content: center;
                        align-items: center;
                        min-height: 100vh;
                    }
                    
                    .warning-container {
                        background-color: #fff3cd;
                        color: #856404;
                        padding: 30px;
                        border-radius: 8px;
                        box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                        width: 100%;
                        max-width: 500px;
                        text-align: center;
                    }
                    
                    .logo {
                        max-height: 80px;
                        margin-bottom: 20px;
                    }
                    
                    .back-btn {
                        display: inline-block;
                        margin-top: 20px;
                        color: #4CAF50;
                        text-decoration: none;
                        font-weight: bold;
                    }
                </style>
            </head>
            <body>
                <div class="warning-container">
                    <img src="/PIC.png" alt="Logo da Empresa" class="logo">
                    <h3>CPF Já Cadastrado</h3>
                    <p>Este CPF já está registrado em nosso sistema</p>
                    <a href="/cadastro" class="back-btn">Voltar ao formulário</a>
                </div>
            </body>
        </html>
        """
    
    # Adiciona novo usuário
    novo_usuario = {
        "cpf": cpf,
        "nome": nome,
        "email": email,
        "celular": celular,
        "data_cadastro": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    dados.append(novo_usuario)
    salvar_dados(dados)
    
    return """
    <html>
        <head>
            <style>
                body {
                    background-color: #f5f5f5;
                    font-family: Arial, sans-serif;
                    margin: 0;
                    padding: 20px;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                    min-height: 100vh;
                }
                
                .success-container {
                    background-color: #d4edda;
                    color: #155724;
                    padding: 30px;
                    border-radius: 8px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                    width: 100%;
                    max-width: 500px;
                    text-align: center;
                }
                
                .logo {
                    max-height: 80px;
                    margin-bottom: 20px;
                }
            </style>
            <script>
                setTimeout(function() {
                    window.location.href = "/";
                }, 3000);
            </script>
        </head>
        <body>
            <div class="success-container">
                <img src="/PIC.png" alt="Logo da Empresa" class="logo">
                <h3>Cadastro Realizado com Sucesso!</h3>
                <p>Você será redirecionado para a página inicial em 3 segundos...</p>
            </div>
        </body>
    </html>
    """

# Página da câmera otimizada para dispositivos móveis
@app.get("/camera", response_class=HTMLResponse)
def camera_page():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
        <title>Leitor de QR Code</title>
        <style>
            * {
                box-sizing: border-box;
                -webkit-tap-highlight-color: transparent;
            }
            body {
                background-color: #121212;
                font-family: 'Roboto', Arial, sans-serif;
                margin: 0;
                padding: 0;
                touch-action: manipulation;
                color: white;
                display: flex;
                flex-direction: column;
                height: 100vh;
            }
            .header {
                padding: 15px;
                text-align: center;
                background: #1e1e1e;
            }
            .logo {
                max-height: 50px;
                max-width: 100%;
            }
            #video-container {
                flex-grow: 1;
                position: relative;
                overflow: hidden;
                background-color: #000;
            }
            #video {
                width: 100%;
                height: 100%;
                object-fit: cover;
                transform: scaleX(-1);
            }
            .scan-area {
                position: absolute;
                top: 50%;
                left: 50%;
                transform: translate(-50%, -50%);
                width: 70%;
                height: 30%;
                border: 3px solid #4CAF50;
                border-radius: 8px;
                z-index: 10;
                pointer-events: none;
            }
            .controls {
                padding: 15px;
                text-align: center;
                background: #1e1e1e;
            }
            .btn {
                padding: 12px 24px;
                background-color: #4CAF50;
                color: white;
                border: none;
                border-radius: 25px;
                font-weight: bold;
                font-size: 1rem;
                cursor: pointer;
            }
            #result {
                margin-top: 10px;
                padding: 10px;
                background: #2d2d2d;
                border-radius: 5px;
                display: none;
            }
            @media (orientation: landscape) {
                .scan-area {
                    width: 30%;
                    height: 60%;
                }
            }
        </style>
        <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
        <script src="https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js"></script>
    </head>
    <body>
        <div class="header">
            <img src="/PIC.png" alt="Logo" class="logo">
            <h2>Leitor de QR Code</h2>
        </div>
        
        <div id="video-container">
            <video id="video" playsinline></video>
            <div class="scan-area"></div>
        </div>
        
        <div class="controls">
            <button id="startButton" class="btn">Iniciar Câmera</button>
            <div id="result"></div>
        </div>

        <script>
            const video = document.getElementById('video');
            const startButton = document.getElementById('startButton');
            const resultDiv = document.getElementById('result');
            
            let stream = null;
            let scanning = false;
            let canvas = document.createElement('canvas');
            let context = canvas.getContext('2d');
            
            // Função para iniciar a câmera
            async function startCamera() {
                try {
                    stream = await navigator.mediaDevices.getUserMedia({
                        video: {
                            facingMode: 'environment', // Usa a câmera traseira
                            width: { ideal: 1280 },
                            height: { ideal: 720 }
                        },
                        audio: false
                    });
                    
                    video.srcObject = stream;
                    await video.play();
                    
                    startButton.textContent = 'Procurando QR Code...';
                    startButton.disabled = true;
                    
                    // Inicia a detecção
                    scanning = true;
                    detectQR();
                } catch (err) {
                    console.error("Erro ao acessar a câmera:", err);
                    resultDiv.style.display = 'block';
                    resultDiv.innerHTML = `
                        <p style="color: #ff4444;">Erro ao acessar a câmera:</p>
                        <p>${err.message}</p>
                        <p>Certifique-se de permitir o acesso à câmera.</p>
                    `;
                }
            }
            
            // Função para detectar QR Code
            function detectQR() {
                if (!scanning) return;
                
                if (video.readyState === video.HAVE_ENOUGH_DATA) {
                    canvas.width = video.videoWidth;
                    canvas.height = video.videoHeight;
                    
                    // Desenha o frame do vídeo no canvas
                    context.drawImage(video, 0, 0, canvas.width, canvas.height);
                    
                    // Obtém os dados da imagem para análise
                    const imageData = context.getImageData(0, 0, canvas.width, canvas.height);
                    const code = jsQR(imageData.data, imageData.width, imageData.height, {
                        inversionAttempts: 'dontInvert',
                    });
                    
                    // Se encontrou um QR code
                    if (code) {
                        resultDiv.style.display = 'block';
                        resultDiv.innerHTML = `
                            <p><i class="fas fa-check-circle" style="color:#4CAF50;"></i> QR Code detectado:</p>
                            <p>${code.data}</p>
                            <p>Processando...</p>
                        `;
                        
                        // Envia o código para o servidor
                        processQRCode(code.data);
                    } else {
                        // Continua escaneando
                        requestAnimationFrame(detectQR);
                    }
                } else {
                    requestAnimationFrame(detectQR);
                }
            }
            
            // Função para enviar o QR code para o servidor
            async function processQRCode(qrData) {
                try {
                    const response = await fetch('/process-qrcode', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                        },
                        body: JSON.stringify({ qr_data: qrData })
                    });
                    
                    const result = await response.json();
                    
                    if (result.success) {
                        resultDiv.innerHTML = `
                            <p><i class="fas fa-check-circle" style="color:#4CAF50;"></i> CPF registrado com sucesso:</p>
                            <p>${result.cpf}</p>
                            <p>Redirecionando em 3 segundos...</p>
                        `;
                        
                        // Redireciona após 3 segundos
                        setTimeout(() => {
                            window.location.href = "/";
                        }, 3000);
                    } else {
                        resultDiv.innerHTML = `
                            <p style="color: #ff4444;">Erro ao processar QR Code:</p>
                            <p>${result.error || 'Erro desconhecido'}</p>
                            <button onclick="window.location.reload()" class="btn">Tentar Novamente</button>
                        `;
                        scanning = false;
                        startButton.disabled = false;
                        startButton.textContent = 'Tentar Novamente';
                    }
                } catch (err) {
                    console.error("Erro ao processar QR code:", err);
                    resultDiv.innerHTML = `
                        <p style="color: #ff4444;">Erro ao processar QR Code:</p>
                        <p>${err.message}</p>
                        <button onclick="window.location.reload()" class="btn">Tentar Novamente</button>
                    `;
                    scanning = false;
                    startButton.disabled = false;
                    startButton.textContent = 'Tentar Novamente';
                }
            }
            
            // Parar a câmera quando a página for fechada
            window.addEventListener('beforeunload', () => {
                if (stream) {
                    stream.getTracks().forEach(track => track.stop());
                }
            });
            
            // Inicia quando o botão é clicado
            startButton.addEventListener('click', startCamera);
        </script>
    </body>
    </html>
    """

# Rota para processar o QR code escaneado
@app.post("/process-qrcode")
async def process_qrcode(request: Request):
    data = await request.json()
    qr_data = data.get('qr_data')
    
    try:
        # Decodifica o CPF
        cpf = decrypt_cpf(qr_data, SECRET_KEY)
        
        # Valida o CPF
        if not re.match(r'^\d{11}$', cpf):
            return JSONResponse(
                status_code=400,
                content={"success": False, "error": "CPF inválido no QR Code"}
            )
        
        # Salva no registro
        salvar_registro(cpf)
        
        return {"success": True, "cpf": cpf}
        
    except Exception as e:
        return JSONResponse(
            status_code=400,
            content={"success": False, "error": str(e)}
        )

# Página para gerar QR Code
@app.get("/gerar-qrcode", response_class=HTMLResponse)
def gerar_qrcode_page():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
        <title>Gerar QR Code</title>
        <style>
            * {
                box-sizing: border-box;
                -webkit-tap-highlight-color: transparent;
            }
            body {
                background-color: #121212;
                font-family: 'Roboto', Arial, sans-serif;
                margin: 0;
                padding: 20px;
                color: white;
                display: flex;
                flex-direction: column;
                min-height: 100vh;
            }
            .generator-container {
                max-width: 500px;
                margin: 0 auto;
                width: 100%;
                text-align: center;
            }
            .logo {
                max-height: 80px;
                max-width: 100%;
                margin-bottom: 20px;
            }
            input[type="text"] {
                width: 100%;
                padding: 15px;
                margin-bottom: 20px;
                border-radius: 8px;
                border: none;
                font-size: 1rem;
            }
            button {
                width: 100%;
                padding: 15px;
                background-color: #4CAF50;
                color: white;
                border: none;
                border-radius: 8px;
                font-size: 1rem;
                font-weight: bold;
                cursor: pointer;
                margin-bottom: 20px;
            }
            #qrcode-container {
                margin: 20px 0;
                padding: 20px;
                background: white;
                border-radius: 8px;
                display: none;
            }
            #qrcode-img {
                max-width: 100%;
                height: auto;
            }
            #codigo-criptografado {
                margin-top: 20px;
                padding: 15px;
                background: #2d2d2d;
                border-radius: 8px;
                word-break: break-all;
                font-family: monospace;
                display: none;
            }
            .back-btn {
                display: inline-block;
                margin-top: 20px;
                padding: 12px 24px;
                background-color: #4CAF50;
                color: white;
                text-decoration: none;
                border-radius: 25px;
                font-weight: bold;
            }
        </style>
        <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
    </head>
    <body>
        <div class="generator-container">
            <img src="/PIC.png" alt="Logo" class="logo">
            <h2>Gerar QR Code</h2>
            
            <input type="text" id="cpf" placeholder="Digite o CPF (apenas números)" maxlength="11">
            <button onclick="gerarQRCode()">
                Gerar QR Code
            </button>
            
            <div id="qrcode-container">
                <img id="qrcode-img">
            </div>
            
            <div id="codigo-criptografado"></div>
            
            <a href="/" class="back-btn">Voltar ao menu</a>
        </div>

        <script>
            function gerarQRCode() {
                const cpf = document.getElementById('cpf').value;
                if(!cpf || !/^\d{11}$/.test(cpf)) {
                    alert('Por favor, digite um CPF válido (11 dígitos numéricos)');
                    return;
                }
                
                const btn = document.querySelector('button');
                btn.disabled = true;
                btn.textContent = 'Gerando...';
                
                fetch('/gerar-qrcode', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded',
                    },
                    body: `cpf=${encodeURIComponent(cpf)}`
                })
                .then(response => response.json())
                .then(data => {
                    if(data.error) {
                        alert('Erro: ' + data.error);
                    } else {
                        const qrContainer = document.getElementById('qrcode-container');
                        const qrImg = document.getElementById('qrcode-img');
                        qrImg.src = data.qrcode;
                        qrContainer.style.display = 'block';
                        
                        const codeDiv = document.getElementById('codigo-criptografado');
                        codeDiv.innerHTML = `
                            <p><strong>Código criptografado:</strong></p>
                            <p>${data.encrypted_cpf}</p>
                        `;
                        codeDiv.style.display = 'block';
                    }
                })
                .catch(error => {
                    alert('Erro ao gerar QR Code: ' + error.message);
                })
                .finally(() => {
                    btn.disabled = false;
                    btn.textContent = 'Gerar QR Code';
                });
            }
            
            // Máscara para CPF
            document.getElementById('cpf').addEventListener('input', function(e) {
                this.value = this.value.replace(/\D/g, '');
                if(this.value.length > 11) {
                    this.value = this.value.slice(0, 11);
                }
            });
        </script>
    </body>
    </html>
    """

@app.post("/gerar-qrcode")
async def gerar_qrcode(cpf: str = Form(...)):
    try:
        if not re.match(r'^\d{11}$', cpf):
            raise ValueError("CPF deve conter exatamente 11 dígitos numéricos")
        
        encrypted_cpf = encrypt_cpf(cpf, SECRET_KEY)
        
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
            "qrcode": img_str,
            "encrypted_cpf": encrypted_cpf
        }
    except Exception as e:
        return {"error": str(e)}

# Página de registros
@app.get("/registros", response_class=HTMLResponse)
def ver_registros():
    registros = carregar_registros()
    
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
        <title>Registros de Acesso</title>
        <style>
            * {
                box-sizing: border-box;
                -webkit-tap-highlight-color: transparent;
            }
            body {
                background-color: #121212;
                font-family: 'Roboto', Arial, sans-serif;
                margin: 0;
                padding: 0;
                color: white;
            }
            .container {
                max-width: 100%;
                padding: 20px;
            }
            .header {
                text-align: center;
                margin-bottom: 20px;
            }
            .logo {
                max-height: 80px;
                max-width: 100%;
            }
            table {
                width: 100%;
                border-collapse: collapse;
                margin-top: 20px;
                font-size: 0.9rem;
            }
            th, td {
                padding: 12px;
                text-align: left;
                border-bottom: 1px solid #444;
            }
            th {
                background-color: #4CAF50;
                color: white;
                position: sticky;
                top: 0;
            }
            tr:nth-child(even) {
                background-color: #2d2d2d;
            }
            .back-btn {
                display: inline-block;
                margin-top: 20px;
                padding: 12px 24px;
                background-color: #4CAF50;
                color: white;
                text-decoration: none;
                border-radius: 25px;
                font-weight: bold;
            }
            @media (max-width: 600px) {
                table {
                    font-size: 0.8rem;
                }
                th, td {
                    padding: 8px;
                }
            }
        </style>
        <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
    </head>
    <body>
        <div class="container">
            <div class="header">
                <img src="/PIC.png" alt="Logo" class="logo">
                <h2>Registros de Acesso</h2>
            </div>
            
            <div style="overflow-x: auto;">
                <table>
                    <thead>
                        <tr>
                            <th>CPF</th>
                            <th>Data e Hora</th>
                        </tr>
                    </thead>
                    <tbody>
    """
    
    for registro in registros:
        html += f"""
                        <tr>
                            <td>{registro['cpf']}</td>
                            <td>{registro['data_hora']}</td>
                        </tr>
        """
    
    html += """
                    </tbody>
                </table>
            </div>
            
            <div style="text-align: center; margin-top: 20px;">
                <a href="/" class="back-btn">Voltar ao menu</a>
            </div>
        </div>
    </body>
    </html>
    """
    
    return html

@app.get("/PIC.png")
async def get_logo():
    return FileResponse("PIC.png")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)