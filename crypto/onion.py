import struct
import os
from crypto import aead

# Estrutura da Camada: [Next IP (16 bytes)][Next Port (2 bytes)][Payload]
ADDR_SIZE = 16
PORT_SIZE = 2

def wrap_layers(payload, hops_info):
    """
    Encapsula o payload em múltiplas camadas.
    hops_info: lista de (session_key, next_ip, next_port)
    Deve ser passada na ORDEM INVERSA (do destino para a origem).
    """
    current_data = payload
    for key, next_ip, next_port in hops_info:
        ip_bytes = next_ip.encode().ljust(ADDR_SIZE, b'\x00')
        port_bytes = struct.pack(">H", next_port)
        layer_content = ip_bytes + port_bytes + current_data
        current_data = aead.encrypt_payload(key, 0, layer_content)
    return current_data

def unwrap_layer(data, session_key):
    """
    Remove uma camada de criptografia e extrai o próximo destino.
    """
    decrypted, _ = aead.decrypt_payload(session_key, data)
    
    next_ip = decrypted[:ADDR_SIZE].rstrip(b'\x00').decode()
    next_port = struct.unpack(">H", decrypted[ADDR_SIZE:ADDR_SIZE+PORT_SIZE])[0]
    inner_payload = decrypted[ADDR_SIZE+PORT_SIZE:]
    
    return next_ip, next_port, inner_payload
