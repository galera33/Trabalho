import base64
import qrcode
from hashlib import sha256
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding

SECRET_KEY = "sua_chave_secreta_aqui"  # Deve ser a mesma usada no decrypt

def encrypt_cpf(cpf: str) -> str:
    """
    Criptografa um CPF usando AES-256-CBC
    
    Args:
        cpf (str): CPF a ser criptografado (apenas dígitos)
        
    Returns:
        str: String Base64 contendo IV + texto cifrado
    """
    # Validação básica do CPF
    if not cpf.isdigit() or len(cpf) != 11:
        raise ValueError("CPF deve conter exatamente 11 dígitos")

    # Gera um IV aleatório (16 bytes)
    iv = b'\x1a\x2b\x3c\x4d\x5e\x6f\x70\x81\x92\xa3\xb4\xc5\xd6\xe7\xf8\x09'  # Exemplo fixo, na prática use os.urandom(16)

    # Deriva a chave a partir da SECRET_KEY
    key_hex = sha256(SECRET_KEY.encode('utf-8')).hexdigest()
    key = key_hex[:32].encode('ascii')

    # Prepara o texto com padding PKCS7
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(cpf.encode('utf-8')) + padder.finalize()

    # Criptografa
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Concatena IV + texto cifrado em Base64
    combined = iv + base64.b64encode(ciphertext)
    return base64.b64encode(combined).decode('utf-8')

def generate_qrcode(cpf: str, filename: str = "cpf_encrypted.png"):
    """
    Gera um QR Code com o CPF criptografado
    
    Args:
        cpf (str): CPF a ser codificado (apenas dígitos)
        filename (str): Nome do arquivo de saída
    """
    encrypted = encrypt_cpf(cpf)
    
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(encrypted)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(filename)
    print(f"QR Code gerado com sucesso: {filename}")

# Exemplo de uso
if __name__ == "__main__":
    cpf_input = input("Digite o CPF (apenas números): ").strip()
    generate_qrcode(cpf_input)