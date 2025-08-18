import requests
import cv2
import json
import os
import re
from datetime import datetime
from hashlib import sha256
from base64 import b64decode
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding

# Configurações da API
BASE_URL = "https://voudevolks.dev01.rpm.com.br/api"
API_TOKEN = "f8331af6befa173f8cec0bc46df542"  # Substitua pelo token válido
SECRET_KEY = "ZFK7kU1n0YkOqiXqTZAm"  # A ser fornecida por email

# Configuração de diretórios
DATA_DIR = "dados_cpf"
os.makedirs(DATA_DIR, exist_ok=True)

# Funções auxiliares para formatação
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

def save_cpf_to_file(cpf: str, operation: str):
    """Salva o CPF em arquivo específico para cada operação"""
    files = {
        "leitura": "cpf_lido.txt",
        "verificacao": "cpf_verificado.txt",
        "cadastro": "cpf_cadastrado.txt",
        "atividade": "cpf_atividade.txt"
    }
    filepath = Path(DATA_DIR) / files.get(operation, "cpf_generico.txt")
    with open(filepath, 'a', encoding='utf-8') as f:
        f.write(f"{datetime.now().isoformat()} - {cpf}\n")

# Funções principais
def ler_qrcode():
    """Captura QR Code pela câmera e retorna o CPF descriptografado"""
    print("\n" + "="*40)
    print("Posicione o QR Code na frente da câmera")
    print("Pressione 'q' para cancelar")
    
    cap = cv2.VideoCapture(0)
    detector = cv2.QRCodeDetector()
    cpf = None
    
    try:
        while True:
            ret, frame = cap.read()
            if not ret:
                print("Erro ao capturar imagem da câmera")
                break
            
            data, _, _ = detector.detectAndDecode(frame)
            cv2.imshow("Leitor de QR Code", frame)
            
            if cv2.waitKey(1) & 0xFF == ord('q'):
                print("Leitura cancelada pelo usuário")
                break
                
            if data:
                try:
                    cpf = decrypt_cpf(data)
                    print(f"\nCPF decodificado com sucesso: {cpf}")
                    save_cpf_to_file(cpf, "leitura")
                    break
                except Exception as e:
                    print(f"\nErro na decodificação: {e}")
                    continue
                    
    finally:
        cap.release()
        cv2.destroyAllWindows()
    
    return cpf

def decrypt_cpf(encrypted_data: str) -> str:
    """Descriptografa o CPF usando AES-256-CBC"""
    try:
        raw = b64decode(encrypted_data)
        if len(raw) < 17:
            raise ValueError("Dado criptografado inválido")
        
        iv, ciphertext = raw[:16], raw[16:]
        key = sha256(SECRET_KEY.encode()).digest()
        
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(padded) + unpadder.finalize()).decode('utf-8')
        
    except Exception as e:
        raise ValueError(f"Falha na descriptografia: {str(e)}")

def verificar_cpf(cpf: str) -> bool:
    """Verifica status do CPF usando o endpoint correto"""
    try:
        cpf_formatado = formatar_cpf(cpf)
        print(f"\nVerificando CPF: {cpf_formatado}")
        
        response = requests.post(
            f"https://voudevolks.dev01.rpm.com.br/api/evento/cpf-status",
            json={"cpf": cpf_formatado},
            headers={
                "Content-Type": "application/json",
                "Token": API_TOKEN
            },
            timeout=10
        )
        
        
        log_api_request("cpf-status", cpf_formatado, response)
        
        if response.status_code == 200:
            data = response.json()
            if data.get('dados', {}).get('existe'):
                print("Status: CPF já cadastrado")
                save_cpf_to_file(cpf, "verificacao")
                return True
            print("Status: CPF não encontrado")
            return False
            
        print(f"Erro na API: {response.status_code} - {response.text}")
        return False
        
    except requests.exceptions.RequestException as e:
        print(f"Erro de conexão: {e}")
        return False

def registrar_usuario(cpf: str) -> bool:
    """Realiza pré-cadastro com dados formatados"""
    try:
        print("\n" + "="*40)
        print("PRÉ-CADASTRO DE PARTICIPANTE".center(40))
        print("="*40)
        
        # Validação do nome
        nome = input("Nome completo: ").strip()
        while not nome:
            print("Nome é obrigatório!")
            nome = input("Nome completo: ").strip()
        
        # Validação do email
        while True:
            email = input("Email: ").strip()
            if validar_email(email):
                break
            print("Formato inválido! Use: usuario@provedor.com")
        
        # Validação do celular
        while True:
            celular = input("Celular com DDD: ").strip()
            celular_limpo = re.sub(r'\D', '', celular)
            if len(celular_limpo) >= 10:
                celular_formatado = formatar_celular(celular)
                break
            print("Número inválido! Digite DDD + número (10 ou 11 dígitos)")
        
        cpf_formatado = formatar_cpf(cpf)
        
        # Montagem do payload
        payload = {
            "nome": nome,
            "email": email,
            "cpf": cpf_formatado,
            "celular": celular_formatado
        }
        print(f"• CPF: {cpf_formatado}")
        verificar_cpf(cpf_formatado)
        print("\nDados para cadastro:")
        print(f"• Nome: {nome}")
        print(f"• Celular: {celular_formatado}")
        print(f"• Email: {email}")
        
        confirma = input("\nConfirmar cadastro (S/N)? ").strip().upper()
        if confirma != 'S':
            print("Cadastro cancelado")
            return False
        
        # Envio para API
        response = requests.post(
            f"https://voudevolks.dev01.rpm.com.br/api/evento/pre-cadastro",
            json=payload,
            headers={
                "Content-Type": "application/json",
                "Token": API_TOKEN
            },
            timeout=15
        )
        
        log_api_request("pre-cadastro", cpf_formatado, response)
        
        if response.status_code == 200:
            print("\nCadastro realizado com sucesso!")
            save_cpf_to_file(cpf, "cadastro")
            return True
            
        if response.status_code == 400:
            errors = response.json().get('erros', {})
            print("\nErros no cadastro:")
            for field, msg in errors.items():
                print(f"- {field}: {msg}")
        else:
            print(f"\nErro no cadastro: {response.status_code} - {response.text}")
            
        return False
        
    except Exception as e:
        print(f"\nErro durante o cadastro: {e}")
        return False

def registrar_atividade(cpf: str) -> bool:
    """Registra atividade para o CPF informado"""
    try:
        print("\n" + "="*40)
        print("REGISTRO DE ATIVIDADE".center(40))
        print("="*40)
        print("1. Skyline")
        print("2. The One")
        
        while True:
            escolha = input("Escolha a atividade (1/2): ").strip()
            if escolha in ('1', '2'):
                break
            print("Opção inválida! Digite 1 ou 2")
        
        atividade = "skyline" if escolha == "1" else "theone"
        cpf_formatado = formatar_cpf(cpf)
        
        response = requests.post(
            f"https://voudevolks.dev01.rpm.com.br/api/evento/atividade",
            json={
                "cpf": cpf_formatado,
                "atividade": atividade
            },
            headers={
                "Content-Type": "application/json",
                "Token": API_TOKEN
            },
            timeout=10
        )
        
        log_api_request("atividade", cpf_formatado, response)
        
        if response.status_code == 200:
            data = response.json()
            print("\nAtividade registrada com sucesso!")
            if data.get('numero_sorte'):
                print("\nNúmeros da sorte:")
                for num in data['numero_sorte']:
                    print(f"- {num['origem']}: Série {num['serie']}, Número {num['numero']}")
            save_cpf_to_file(cpf, "atividade")
            return True
            
        print(f"\nErro ao registrar atividade: {response.status_code} - {response.text}")
        return False
        
    except Exception as e:
        print(f"\nErro durante registro de atividade: {e}")
        return False

def log_api_request(endpoint: str, cpf: str, response: requests.Response):
    """Registra todas as interações com a API"""
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "endpoint": endpoint,
        "cpf": cpf,
        "status_code": response.status_code,
        "request": {
            "url": response.request.url,
            "method": response.request.method,
            "body": response.request.body.decode('utf-8') if response.request.body else None
        },
        "response": response.json() if response.content else None
    }
    
    with open("api_logs.json", "a", encoding="utf-8") as f:
        json.dump(log_entry, f, ensure_ascii=False, indent=2)
        f.write(",\n")

def processar_qrcode():
    """Fluxo completo de processamento do QR Code"""
    cpf = ler_qrcode()
    if not cpf:
        return
        
    if verificar_cpf(cpf):
        registrar_atividade(cpf)
    else:
        print("\nCPF não cadastrado. Por favor complete o cadastro.")
        if registrar_usuario(cpf):
            registrar_atividade(cpf)

def main():
    """Menu principal interativo"""
    while True:
        print("\n" + "="*40)
        print("MENU PRINCIPAL".center(40))
        print("="*40)
        print("1. Ler QR Code e registrar atividade")
        print("2. Verificar CPF")
        print("3. Cadastrar novo participante")
        print("4. Registrar atividade manualmente")
        print("0. Sair")
        print("="*40)
        
        escolha = input("Escolha uma opção: ").strip()
        
        if escolha == "1":
            processar_qrcode()
        elif escolha == "2":
            cpf = input("\nDigite o CPF (somente números): ").strip()
            verificar_cpf(cpf)
        elif escolha == "3":
            cpf = input("\nDigite o CPF (somente números): ").strip()
            registrar_usuario(cpf)
        elif escolha == "4":
            cpf = input("\nDigite o CPF (somente números): ").strip()
            registrar_atividade(cpf)
        elif escolha == "0":
            print("\nSaindo do sistema...")
            break
        else:
            print("\nOpção inválida. Tente novamente.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAplicação interrompida pelo usuário")
    except Exception as e:
        print(f"\nErro não tratado: {type(e).__name__} - {str(e)}")