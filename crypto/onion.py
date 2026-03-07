import struct
import os
from crypto import aead

# Estrutura da Camada: [Next IP (16 bytes)][Next Port (2 bytes)][Payload]
ADDR_SIZE = 16
PORT_SIZE = 2
CELL_SIZE = 1024 # Fixed size to hide metadata

def wrap_layers(payload, hops_info):
    """
    Encapsula o payload em múltiplas camadas.
    hops_info: lista de (session_key, next_ip, next_port)
    """
    # 1. Padding inicial para o payload atingir o tamanho fixo da célula
    if len(payload) > CELL_SIZE - ADDR_SIZE - PORT_SIZE - 28: # 28 = overhead do AEAD (12 nonce + 16 mac)
        raise Exception(f"Payload too large for cell size {CELL_SIZE}")
    
    # Adicionar padding aleatório para preencher a célula
    padding_len = (CELL_SIZE - ADDR_SIZE - PORT_SIZE - 28) - len(payload)
    current_data = struct.pack(">H", len(payload)) + payload + os.urandom(padding_len)

    for key, next_ip, next_port in hops_info:
        ip_bytes = next_ip.encode().ljust(ADDR_SIZE, b'\x00')
        port_bytes = struct.pack(">H", next_port)
        layer_content = ip_bytes + port_bytes + current_data
        
        # Usar um counter aleatório ou derivado para evitar nonce reuse se múltiplos pacotes por circuito
        # No MVP usamos 0 como simplificação, mas aqui vamos usar um aleatório de 32-bits para o counter interno
        random_counter = struct.unpack(">I", os.urandom(4))[0]
        current_data = aead.encrypt_payload(key, random_counter, layer_content)
    
    return current_data

def unwrap_layer(data, session_key):
    """
    Remove uma camada de criptografia e extrai o próximo destino.
    """
    decrypted, _ = aead.decrypt_payload(session_key, data)
    
    next_ip = decrypted[:ADDR_SIZE].rstrip(b'\x00').decode()
    next_port = struct.unpack(">H", decrypted[ADDR_SIZE:ADDR_SIZE+PORT_SIZE])[0]
    inner_payload = decrypted[ADDR_SIZE+PORT_SIZE:]
    
    # Se formos o destino final ("0.0.0.0"), remover o padding do payload
    if next_ip == "0.0.0.0":
        original_len = struct.unpack(">H", inner_payload[:2])[0]
        inner_payload = inner_payload[2:2+original_len]

    return next_ip, next_port, inner_payload
