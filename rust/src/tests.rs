#[cfg(test)]
mod tests {
    use crate::protocol::session::SecureSession;
    use crate::onion::cell::OnionCell;
    use crate::crypto::identity;

    #[test]
    fn test_dual_key_identity_flow() {
        let pass = "test_pass";
        let user_id = identity::generate_identity(pass).unwrap();
        assert!(!user_id.is_empty());

        let id = identity::load_identity(pass).expect("Failed to load identity");
        assert_eq!(id.ed_verifying_key.as_bytes().len(), 32);
        assert_eq!(id.x_public_key.as_bytes().len(), 32);
    }

    #[test]
    fn test_sliding_window_out_of_order() {
        let key = [0u8; 32];
        let prefix = [1u8; 8];
        let mut session_tx = SecureSession::new(key, prefix);
        let mut session_rx = SecureSession::new(key, prefix);

        // Gera mensagens 1, 2, 3
        let c1 = session_tx.encrypt(b"msg1").unwrap();
        let c2 = session_tx.encrypt(b"msg2").unwrap();
        let c3 = session_tx.encrypt(b"msg3").unwrap();

        // Recebe for de ordem: 3, então 1, então 2
        session_rx.decrypt(&c3, Some(3)).expect("Failed 3");
        session_rx.decrypt(&c1, Some(1)).expect("Failed 1");
        session_rx.decrypt(&c2, Some(2)).expect("Failed 2");

        // Tenta replay da 2
        let res = session_rx.decrypt(&c2, Some(2));
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("already received"));
    }

    #[test]
    fn test_mutual_authentication() {
        use crate::protocol::handshake::NoiseHandshake;
        
        // Setup identities
        let id_alice = identity::Identity {
            ed_signing_key: ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng),
            ed_verifying_key: ed25519_dalek::VerifyingKey::from(&ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)), // Placeholder
            x_static_secret: x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::OsRng),
            x_public_key: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::OsRng)), // Placeholder
        };
        // Fix placeholder keys for actual testing
        let mut id_alice = id_alice;
        id_alice.ed_verifying_key = ed25519_dalek::VerifyingKey::from(&id_alice.ed_signing_key);
        id_alice.x_public_key = x25519_dalek::PublicKey::from(&id_alice.x_static_secret);

        let id_bob = identity::Identity {
            ed_signing_key: ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng),
            ed_verifying_key: ed25519_dalek::VerifyingKey::from(&ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)),
            x_static_secret: x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::OsRng),
            x_public_key: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::OsRng)),
        };
        let mut id_bob = id_bob;
        id_bob.ed_verifying_key = ed25519_dalek::VerifyingKey::from(&id_bob.ed_signing_key);
        id_bob.x_public_key = x25519_dalek::PublicKey::from(&id_bob.x_static_secret);

        // Simulando Handshake (Simplified Hash verification)
        let mut h_alice = NoiseHandshake::new_initiator(&id_alice, None).unwrap();
        let mut h_bob = NoiseHandshake::new_responder(&id_bob).unwrap();

        // 1. A -> B
        let mut m1 = [0u8; 1024];
        let n1 = h_alice.write_message(&[], &mut m1).unwrap();
        h_bob.read_message(&m1[..n1], &mut [0u8; 1024]).unwrap();

        // 2. B -> A
        let mut m2 = [0u8; 1024];
        let n2 = h_bob.write_message(&[], &mut m2).unwrap();
        h_alice.read_message(&m2[..n2], &mut [0u8; 1024]).unwrap();

        // 3. A -> B
        let mut m3 = [0u8; 1024];
        let n3 = h_alice.write_message(&[], &mut m3).unwrap();
        h_bob.read_message(&m3[..n3], &mut [0u8; 1024]).unwrap();

        assert!(h_alice.is_finished());
        assert!(h_bob.is_finished());

        // Test Mutual Auth
        let sig_alice = h_alice.sign_transcript(&id_alice).unwrap();
        h_bob.verify_peer_signature(&id_alice.ed_verifying_key.to_bytes(), &sig_alice).expect("Bob should verify Alice");

        let sig_bob = h_bob.sign_transcript(&id_bob).unwrap();
        h_alice.verify_peer_signature(&id_bob.ed_verifying_key.to_bytes(), &sig_bob).expect("Alice should verify Bob");
        
        // Test Fail (MITM/Spoof)
        let fake_id = ed25519_dalek::VerifyingKey::from(&ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng));
        let res = h_alice.verify_peer_signature(&fake_id.to_bytes(), &sig_bob);
        assert!(res.is_err(), "Verification should fail for wrong ID");
    }

    #[test]
    fn test_onion_cell_framing() {
        use crate::onion::cell::CellType;
        let payload = vec![0xAA; 100];
        let cell = OnionCell::new(CellType::Relay, 1234, &payload).unwrap();
        
        let bytes = cell.to_bytes();
        assert_eq!(bytes.len(), 1024);
        assert_eq!(bytes[0], CellType::Relay as u8);
        
        let recovered = OnionCell::from_bytes(&bytes).unwrap();
        assert_eq!(recovered.circuit_id, 1234);
        assert_eq!(&recovered.data[..100], &payload[..]);
    }

    #[test]
    fn test_onion_circuit_layering() {
        use crate::protocol::session::SecureSession;
        use crate::onion::circuit::OnionCircuit;
        
        let mut circuit = OnionCircuit::new();
        
        // Simular 3 hops com chaves diferentes
        let s1 = SecureSession::new([1u8; 32], [0u8; 8]);
        let s2 = SecureSession::new([2u8; 32], [0u8; 8]);
        let s3 = SecureSession::new([3u8; 32], [0u8; 8]);
        
        circuit.add_hop(s1);
        circuit.add_hop(s2);
        circuit.add_hop(s3);
        
        let original_payload = b"Top Secret Onion Message";
        let wrapped_cell = circuit.wrap_payload(original_payload).unwrap();
        
        // Simulando Relays - Cada um descriptografa sua camada
        let mut r1_session = SecureSession::new([1u8; 32], [0u8; 8]);
        let mut r2_session = SecureSession::new([2u8; 32], [0u8; 8]);
        let mut r3_session = SecureSession::new([3u8; 32], [0u8; 8]);
        
        // Em um circuito real, os counters seriam gerenciados pelo handshake. 
        // Aqui usamos explicit_counter=1 para o teste.
        let layer1 = r1_session.decrypt(&wrapped_cell.data, Some(1)).unwrap();
        let layer2 = r2_session.decrypt(&layer1, Some(1)).unwrap();
        let final_plaintext = r3_session.decrypt(&layer2, Some(1)).unwrap();
        assert_eq!(original_payload, &final_plaintext[..original_payload.len()]);
    }

    #[tokio::test]
    async fn test_circuit_building_flow() {
        use crate::onion::circuit_manager::CircuitManager;
        use crate::node::relay::RelayNode;
        use crate::onion::cell::CellType;
        
        // 1. Setup Client and Relay
        let client_id = identity::Identity {
            ed_signing_key: ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng),
            ed_verifying_key: ed25519_dalek::VerifyingKey::from(&ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)),
            x_static_secret: x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::OsRng),
            x_public_key: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::OsRng)),
        };
        let mut client_id = client_id;
        client_id.ed_verifying_key = ed25519_dalek::VerifyingKey::from(&client_id.ed_signing_key);
        client_id.x_public_key = x25519_dalek::PublicKey::from(&client_id.x_static_secret);

        let mut manager = CircuitManager::new(1001, client_id);
        let relay = RelayNode::new();

        // 2. Client sends CREATE to Relay
        let create_cell = manager.create_first_hop(b"relay_x_pub_32_bytes____________").unwrap();
        let res = relay.handle_cell(create_cell).await.unwrap().unwrap();
        assert_eq!(res.cell_type as u8, CellType::Created as u8);
        assert_eq!(res.circuit_id, 1001);

        // 3. Client sends EXTEND (Relay command 4) through the first hop
        let extend_cell = manager.extend("127.0.0.1:8081", b"node2_x_pub_32_bytes____________").unwrap();
        let res2 = relay.handle_cell(extend_cell).await.unwrap().unwrap();
        
        // Decriptar a resposta EXTENDED (simulada) do relay
        let (cmd, _) = manager.unwrap_relay_cell(res2).unwrap();
        assert_eq!(cmd as u8, 5); // Extended = 5
    }

    #[test]
    fn test_consensus_quorum_verification() {
        use crate::node::consensus::NetworkConsensus;
        use ed25519_dalek::SigningKey;
        
        let sk1 = SigningKey::from_bytes(&[1u8; 32]);
        let auth1_pub = sk1.verifying_key().to_bytes().to_vec();
        
        let sk2 = SigningKey::from_bytes(&[2u8; 32]);
        let auth2_pub = sk2.verifying_key().to_bytes().to_vec();
        
        let sk3 = SigningKey::from_bytes(&[3u8; 32]);
        
        let trusted_list = vec![auth1_pub.clone(), auth2_pub.clone()]; // Only 1 and 2 are trusted

        let mut consensus = NetworkConsensus {
            epoch: 1,
            valid_after: 1000,
            fresh_until: 2000,
            valid_until: 3000,
            nodes: vec![],
            signatures: vec![],
        };

        // 1. Sign with Authority 1 (Trusted)
        consensus.sign(&sk1).unwrap();
        
        // Count valid signatures = 1, Quorum = 2 (Should fail)
        assert!(consensus.verify(&trusted_list, 2, 1500).is_err());

        // 2. Sign with Authority 3 (NOT Trusted)
        consensus.sign(&sk3).unwrap();
        
        // Count valid signatures = 1 (Auth1), Quorum = 2 (Should fail)
        assert!(consensus.verify(&trusted_list, 2, 1500).is_err());

        // 3. Sign with Authority 2 (Trusted)
        consensus.sign(&sk2).unwrap();
        
        // Count valid signatures = 2 (Auth1 + Auth2), Quorum = 2 (Should pass)
        assert!(consensus.verify(&trusted_list, 2, 1500).is_ok());

        // 4. Should fail because expired
        assert!(consensus.verify(&trusted_list, 1, 4000).is_err());
    }
}
