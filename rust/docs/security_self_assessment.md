# Autoavaliação de Segurança — BlackChannel

> ⚠️ **Este documento é uma autoavaliação do autor, não uma auditoria.**
> Nenhum revisor externo, acadêmico ou profissional examinou este código.
> O BlackChannel é um **projeto experimental de estudo** e **não deve ser usado
> para proteger comunicação real**. Protocolos de anonimato levam anos de
> escrutínio público antes de serem confiáveis; este tem semanas de um autor só.

Este arquivo registra quais vetores de ataque foram considerados no desenho e o
que o código efetivamente faz a respeito — para que a distância entre intenção e
implementação fique visível, inclusive para mim.

---

## Vetores considerados

### 1. Correlação de tráfego ponta a ponta (adversário global passivo)
- **Situação:** **não resolvido, e não resolvível neste desenho.**
- **O que existe:** células de tamanho fixo e padding (`RelayCommand::Drop`).
- **Limite honesto:** um adversário que observa entrada e saída da rede
  correlaciona por volume e tempo. O Tor também não resolve isso. Padding
  aumenta o custo do ataque; não o impede.

### 2. Ataques Sybil e consenso dividido
- **Situação:** **parcialmente mitigado.**
- **O que existe:** consenso de diretório multi-assinatura com Ed25519,
  serialização canônica (nós ordenados) e números de epoch monotônicos contra replay.
- **Limite honesto:** isso protege contra *replay* e contra divergência de
  serialização. **Não** impede um atacante de criar muitos nós — resistência a
  Sybil de verdade depende de prova de recurso escasso ou de autoridades de
  diretório confiáveis operadas por partes independentes, e aqui não existe
  nenhuma das duas.

### 3. Ataques de tagging (manipulação de circuito)
- **Situação:** **mitigado.**
- **O que existe:** ChaCha20-Poly1305 (AEAD) em cada salto — qualquer
  modificação falha a decriptação, o cliente registra e destrói o circuito.
- **Limite honesto:** é a mitigação padrão e funciona para o que se propõe.

### 4. Descoberta de guard
- **Situação:** **parcialmente mitigado.**
- **O que existe:** entry guards persistentes e seleção de caminho ponderada por
  flags de banda.
- **Limite honesto:** ponderar por banda reduz a chance de um atacante pequeno
  dominar a seleção, mas *favorece* um atacante com banda. É uma troca, não uma solução.

### 5. Exaustão de buffer / DoS
- **Situação:** **mitigado no caminho previsto.**
- **O que existe:** controle de fluxo SENDME com janela deslizante de 100
  células por salto, no modelo do Tor.
- **Limite honesto:** testado por teste unitário, não sob carga adversarial real.

---

## O que foi efetivamente verificado

- **7 testes unitários em Rust** (`cargo test`), cobrindo: identidade de chave
  dupla, autenticação mútua, framing de célula, camadas de circuito onion,
  construção de circuito, quórum de consenso e janela deslizante fora de ordem.
- **Isso é teste automatizado, não verificação formal.** Nenhuma propriedade foi
  provada em Tamarin, ProVerif, Coq ou equivalente. Nenhum fuzzing. Nenhuma
  análise de canal lateral. Nenhuma revisão por terceiro.

## Primitivas usadas

X25519 (troca de chaves), Ed25519 (identidade e assinatura), ChaCha20-Poly1305
(AEAD). Todas via crates estabelecidas (`dalek`, `RustCrypto`) — não há
criptografia primitiva escrita à mão neste projeto, o que é deliberado.
