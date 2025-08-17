import requests
import cv2
import time
import json
import base64
from datetime import datetime
from hashlib import sha256
from base64 import b64decode
from hashlib import sha256
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding

BASE_URL = "https://promosim-production.up.railway.app/api"
SECRET_KEY = "sua_chave_secreta_aqui"  # Defina sua chave secreta AES aqui

def ler_qrcode():
    print("Abrindo câmera para leitura de QR Code...")
    print("Pressione 'q' para cancelar a leitura")
    
    cap = cv2.VideoCapture(0)
    detector = cv2.QRCodeDetector()
    
    if not cap.isOpened():
        print("Não foi possível abrir a câmera.")
        return None
    
    cpf = None
    try:
        while True:
            ret, frame = cap.read()
            if not ret:
                print("Erro ao capturar frame da câmera")
                break
            
            # Tentar detectar QR code
            data, bbox, _ = detector.detectAndDecode(frame)
            
            # Exibir visualização (opcional)
            try:
                cv2.imshow("Leitor de QR Code (Pressione Q para sair)", frame)
                if cv2.waitKey(1) & 0xFF == ord('q'):
                    print("Leitura cancelada pelo usuário")
                    break
            except:
                pass  # Continua funcionando mesmo sem exibir a janela
            
            if data:
                try:
                    cpf = decrypt_cpf(data)
                    print(f"QR Code detectado e descriptografado com sucesso!")
                    break
                except Exception as e:
                    print(f"QR Code detectado mas inválido: {e}")
                    continue
            
    except KeyboardInterrupt:
        print("\nLeitura interrompida pelo usuário")
    finally:
        cap.release()
        try:
            cv2.destroyAllWindows()
        except:
            pass
    
    return cpf


def decrypt_cpf(encrypted_base64: str) -> str:
    """
    Descriptografa um CPF codificado em Base64 usando AES-256-CBC
    
    Args:
        encrypted_base64 (str): String Base64 contendo o IV + texto cifrado
        
    Returns:
        str: CPF descriptografado
        
    Raises:
        ValueError: Se o Base64 for inválido ou a descriptografia falhar
    """
    try:
        # Decodifica o Base64
        raw = b64decode(encrypted_base64)
        if len(raw) < 17:
            raise ValueError('Base64 inválido ou muito curto')

        # Separa IV e texto cifrado
        iv, ct_b64_ascii = raw[:16], raw[16:]
        ciphertext = b64decode(ct_b64_ascii)

        # Deriva a chave a partir da SECRET_KEY
        key_hex = sha256(SECRET_KEY.encode('utf-8')).hexdigest()
        key = key_hex[:32].encode('ascii')  # Primeiros 32 bytes ASCII do HEX

        # Configura o cipher AES
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        
        # Descriptografa
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()

        # Remove padding PKCS7
        unpadder = padding.PKCS7(128).unpadder()
        data = unpadder.update(padded) + unpadder.finalize()

        return data.decode('utf-8')
        
    except Exception as e:
        raise ValueError(f'Falha na descriptografia: {str(e)}')

def verificar_cpf(cpf):
    try:
        payload = {"cpf": cpf}
        url = f"{BASE_URL}/cpf-status"
        headers = {"Content-Type": "application/json"}
        
        response = requests.post(url, json=payload, headers=headers)
        anotation(response, json_file="verifica.json")
        
        if response.status_code == 200:
            print("Usuário já cadastrado")
            return True
        elif response.status_code == 400:
            print("Usuário não encontrado")
            return False
        else:
            print(f"Erro na verificação: {response.status_code}")
            return None
            
    except requests.exceptions.RequestException as e:
        print(f"Erro de conexão: {e}")
        return None

def anotation(response, json_file, **kwargs):
    with open(json_file, "a", encoding="utf-8") as f:
        try:
            resposta_json = response.json()
        except ValueError:
            resposta_json = {"raw_response": response.text}
        
        anotacao = {
            **resposta_json,
            "status_code": response.status_code,
            "timestamp": datetime.now().isoformat(),
            **kwargs
        }
        
        json.dump(anotacao, f, ensure_ascii=False, indent=4)
        f.write("\n")

def registrar_usuario(cpf):
    try:
        nome = input("Digite o nome completo: ").strip()
        email = input("Digite o email: ").strip()
        celular = input("Digite o celular (com DDD): ").strip()

        payload = {
            "cpf": cpf,
            "name": nome,
            "email": email,
            "cellphone": celular,
            "created_at": datetime.now().isoformat() 
        }

        url = f"{BASE_URL}/pre-registration"
        headers = {"Content-Type": "application/json"}
        response = requests.post(url, json=payload, headers=headers)

        anotation(response, json_file="dados.json")
        
        if response.status_code == 201:
            print("Usuário pré-cadastrado com sucesso!")
            return True
        else:
            print(f"Erro no cadastro: {response.status_code} - {response.text}")
            return False
            
    except Exception as e:
        print(f"Erro ao registrar usuário: {e}")
        return False

def registrar_atividade(cpf):
    try:
        atividade = input("Digite o código da atividade: ").strip()
        if not atividade.isdigit():
            print("Código de atividade inválido.")
            return False

        payload = {
            "cpf": cpf,
            "activity": int(atividade),
            "created_at": datetime.now().isoformat()
        }

        url = f"{BASE_URL}/activities"
        headers = {"Content-Type": "application/json"}
        response = requests.post(url, json=payload, headers=headers)

        anotation(response, json_file="registro.json")

        if response.status_code == 201:
            print("Atividade registrada com sucesso!")
            return True
        else:
            print(f"Erro ao registrar atividade: {response.status_code} - {response.text}")
            return False
            
    except Exception as e:
        print(f"Erro ao registrar atividade: {e}")
        return False

def processar_qrcode():
    cpf = ler_qrcode()
    if cpf:
        if verificar_cpf(cpf):
            # Usuário já cadastrado, registrar atividade
            registrar_atividade(cpf)
        else:
            # Novo usuário, fazer cadastro primeiro
            print("Novo usuário detectado. Por favor, complete o cadastro.")
            if registrar_usuario(cpf):
                registrar_atividade(cpf)

def main():
    while True:
        print("\n--- MENU PRINCIPAL ---")
        print("1. Ler QR Code e registrar atividade")
        print("2. Verificar CPF")
        print("3. Registrar novo usuário")
        print("4. Registrar atividade manualmente")
        print("0. Sair")

        escolha = input("Escolha uma opção: ").strip()

        if escolha == "1":
            processar_qrcode()
        elif escolha == "2":
            cpf = input("Digite o CPF: ").strip()
            verificar_cpf(cpf)
        elif escolha == "3":
            cpf = input("Digite o CPF: ").strip()
            registrar_usuario(cpf)
        elif escolha == "4":
            cpf = input("Digite o CPF: ").strip()
            registrar_atividade(cpf)
        elif escolha == "0":
            print("Saindo do sistema...")
            break
        else:
            print("Opção inválida. Tente novamente.")

if __name__ == "__main__":
    main()