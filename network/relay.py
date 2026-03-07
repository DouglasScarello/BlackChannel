import socket
import threading
from network import framing
from crypto import onion

def start_relay(port, node):
    """
    Inicia o nó no modo Relay. Ele apenas descasca e encaminha.
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(5)
    print(f"🧅 Relay Node active on port {port}...")

    while True:
        conn, addr = server.accept()
        threading.Thread(target=_handle_relay_connection, args=(conn, node)).start()

def _handle_relay_connection(conn, node):
    try:
        # O nó relay deve primeiro fazer o handshake se for uma conexão bc://
        # Mas para simplificar o MVP Onion, vamos assumir que o primeiro salto
        # é um pacote ONION direto se estivermos em modo Relay Mesh.
        
        data = framing.recv_framed(conn)
        if not data: return

        # Para um Relay real, ele precisa saber qual chave usar.
        # No BLACK CHANNEL Onion, cada relay tem um handshake prévio ou
        # uma chave compartilhada derivada da identidade.
        
        # TODO: Implementar lookup de session_key baseada no Peer ID
        # Por enquanto, vamos assumir que o node tem a chave necessária.
        print(f"📦 Processing Onion Layer from {conn.getpeername()}...")
        
        # Placeholder para demonstração: extrair próximo hop
        # ip, port, payload = onion.unwrap_layer(data, node.session_key)
        # forward_to(ip, port, payload)
        
    except Exception as e:
        print(f"❌ Relay error: {e}")
    finally:
        conn.close()
