import socket
import struct
from crypto import onion, identity, handshake, aead
from network import framing

class OnionCircuit:
    def __init__(self, node):
        self.node = node
        self.hops = [] # lista de (ip, port, session_key)

    def add_hop(self, ip, port, peer_id_pub):
        """
        Adiciona um nó ao circuito. 
        Em uma v2, isso faria um Handshake real via rede.
        Para a v1 (MVP), vamos gerar uma chave de sessão efêmera 
        usando DH entre Alice e a identidade do Relay.
        """
        # Gerar segredo efêmero Alice-Relay
        eph_priv, eph_pub_bytes = handshake.generate_ephemeral()
        shared = eph_priv.exchange(peer_id_pub)
        session_key = handshake.derive_session_key(shared)
        
        self.hops.append({
            "ip": ip,
            "port": port,
            "key": session_key
        })
        print(f"🧅 Hop {ip}:{port} added to circuit.")

    def build_packet(self, data, dest_ip, dest_port):
        """
        data: payload final (ex: mensagem cifrada para o destino)
        dest_ip, dest_port: endereço do destino final (Bob)
        """
        # Lista para o wrap_layers: (key, next_ip, next_port)
        # Devemos construir de trás para frente.
        
        # 1. O último hop do circuito deve enviar para o Destino Final
        # 2. O penúltimo hop envia para o último... e assim por diante
        
        hops_config = []
        
        # O último nó do circuito (hops[-1]) recebe e envia para Bob
        current_next_ip = dest_ip
        current_next_port = dest_port
        
        # Percorremos os hops de trás para frente para montar as camadas
        for i in range(len(self.hops)-1, -1, -1):
            hop = self.hops[i]
            hops_config.append((hop['key'], current_next_ip, current_next_port))
            # O próximo hop para a camada anterior é este nó atual
            current_next_ip = hop['ip']
            current_next_port = hop['port']
            
        return onion.wrap_layers(data, hops_config)
