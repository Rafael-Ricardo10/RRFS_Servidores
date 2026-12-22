# 🛡️ RRFS-Servidores

Sistema para **gerenciar servidores Debian ou derivados** (Ubuntu, Mint, Raspberry Pi OS etc.), com foco em **segurança** e **acesso remoto de qualquer lugar do mundo**, sem precisar de IP público nem de domínio.

**Versão atual: V10.0**

---

## 🆕 Novidades da V10.0

- 🔓 **Desbloqueio remoto do disco (LUKS)** pela rede Tox, durante o boot.
- ❌ **Removido o desbloqueio automático por hardware** (chave derivada do próprio computador). A chave não depende mais só da máquina: quem libera o disco é o **seu cliente**.
- 📶 O boot conecta à internet por **cabo ou pelas redes Wi-Fi salvas** no servidor.
- 🧠 Liberação automática pelo cliente, somente quando o hardware e o roteador conferem.
- 🚨 Detecção de violação e vigia de alterações no `/boot`.

> ⚠️ **Atualizando da V9.0:** o desbloqueio automático antigo é removido. Até você ativar o desbloqueio remoto, o boot **pede a senha no local**. Faça a atualização com alguém perto do servidor.

---

## 🚀 O que o sistema faz

- 🔥 **Firewall (UFW)** com regras automáticas que se reparam sozinhas
- 🦠 **Antivírus**
- 🧱 **AppArmor**
- 💽 **Disco criptografado (LUKS)** com desbloqueio remoto e troca de senha
- 🖥️ **Vários servidores** no mesmo cliente, com resumo de estado de cada um
- 🔄 **Atualizações**, rede (cabo/Wi-Fi) e aprovação de clientes

---

## 🌍 Acesso remoto pela rede Tox

O acesso remoto usa o protocolo **[Tox](https://tox.chat/)**, descentralizado e criptografado, com uma **segunda camada de criptografia** própria do sistema.

O sistema cria um **túnel TCP genérico** pela rede Tox, e você pode acessar vários serviços do servidor por esse túnel.

- ✅ **Sem IP público**
- ✅ **Sem domínio**
- ✅ **Sem abrir portas no roteador**
- ✅ Funciona para **servidores domésticos**
- ✅ Comunicação criptografada em duas camadas

---

## 🔐 Controle de acesso

- O login do sistema é feito pelo **usuário root do Debian**.
- O **cliente** precisa ter a **chave** de acesso, e o **administrador precisa aprovar** esse cliente no servidor.
- O firewall **nega entrada e saída por padrão** e cria sozinho as regras necessárias. Você pode adicionar outras.

---

## 💽 Desbloqueio remoto do disco

Funciona com Debian instalado com **LUKS**, com ou sem LVM, e `/boot` sem criptografia, em BIOS Legacy ou UEFI. Não precisa de TPM.

### Como funciona

1. O servidor liga e, antes de abrir o disco, conecta à rede.
2. Um pequeno programa em C, compilado no próprio servidor, chama o seu cliente pelo Tox.
3. O cliente confere o pedido e envia a liberação.
4. O disco abre e o sistema inicia.

A **senha do LUKS digitada no local sempre continua valendo**.

### Duas formas de liberar

| Forma | Como funciona |
|---|---|
| **Manual** | Você digita a senha do LUKS no cliente. A senha não é guardada. |
| **Automática** (opcional) | O cliente guarda uma **chave própria e revogável** e libera sozinho quando o hardware e o roteador conferem. |

O cliente precisa estar **aberto** para receber o pedido.

### Proteções

- **Verificação de hardware:** placa-mãe, processador, dispositivos PCI e placas de rede por cabo.
- **Verificação de rede:** a liberação automática é recusada em outro roteador.
- **Violação:** se o hardware for diferente, o cliente apaga a identidade e a chave daquele servidor e não envia mais nada.
- **Identidade de boot temporária:** vale para uma liberação automática e é trocada quando o servidor volta.
- **Vigia do `/boot`:** alterações feitas com o servidor desligado são detectadas na partida seguinte.

### ⚠️ Limites de segurança

Leia antes de confiar o sistema a dados importantes:

- O `/boot` **não é criptografado**. Quem tiver o disco pode ler o programa e a identidade temporária, e as senhas Wi-Fi usadas no boot.
- Os dados de hardware e rede são informados pelo próprio boot. Um **atacante experiente pode falsificá-los**.
- A vigia do `/boot` avisa **depois** do desbloqueio, e pode ser contornada.
- Se o servidor for levado **junto com o roteador**, ou ligado dentro da sua casa, a liberação automática abre o disco. Use uma senha de login forte.
- Se o servidor for roubado, **não libere** pelo cliente.
- O projeto **não passou por auditoria de segurança**.

### Requisitos e restrições do boot

- Rede com **DHCP** (IP fixo não é suportado).
- Wi-Fi **WPA2 ou aberto**. Não funciona com Wi-Fi somente WPA3, rede corporativa com usuário ou página de login.
- Nesta versão, o desbloqueio remoto vale para **um servidor por cliente**.
- Depois de trocar peças do servidor, digite a senha no local, depois desative e ative o desbloqueio remoto. Se trocar o roteador, a liberação manual continua funcionando; desative e ative para voltar ao automático.

---

## 📁 Organização do projeto

| Pasta | Função | Onde usar |
|---|---|---|
| **`cliente`** | Acessa o servidor à distância (RRFS Cliente) | No computador que você usa para se conectar |
| **`servidor`** | Instala o sistema e gerencia o servidor | No servidor Debian (ou derivado) |

### Como usar

1. Instale a pasta **`servidor`** no servidor.
2. Instale a pasta **`cliente`** no seu computador.
3. Conecte o cliente ao servidor pela rede Tox.
4. No servidor, o administrador **aceita o cliente**.
5. Se quiser, na aba **Disco**, ative o desbloqueio remoto.
6. Faça o primeiro reinício **com alguém perto do servidor**.

> 🔑 Cada instalação cria suas próprias identidades. **Nunca publique** as pastas `dados/` e `dados_tox_cliente/`.

---

## 🙏 Agradecimento ao projeto Tox

Um agradecimento especial à comunidade do **projeto Tox**. Por ser **open source**, o protocolo pôde ser adaptado e usado neste projeto para a comunicação segura entre cliente e servidor.

- 🌍 Site oficial: [https://tox.chat](https://tox.chat)
- 💻 Código do protocolo: [github.com/TokTok/c-toxcore](https://github.com/TokTok/c-toxcore)

---

## 🚧 Status do projeto

⚠️ **Em desenvolvimento.** O sistema já está **funcional**, mas ainda recebe melhorias e correções.

Se encontrar algum problema, abra uma **Issue**. Seu feedback ajuda muito!

---

## ❤️ Apoie o projeto

Este é um projeto open source. Doações são muito bem-vindas e me incentivam a continuar desenvolvendo.

| Forma | Chave |
|---|---|
| **PIX** | `0cd822ec-e5a8-48cb-b17f-a9c4233c7b59` |
| **Bitcoin (BTC)** | `bc1qqz3l07skhpvh4k5dzhcgyh342c76f2y4vmka27` |

Obrigado pelo apoio! 🙌

---

## 🤝 Contribuindo

Sugestões, relatos de bugs e contribuições são bem-vindos. Abra uma **Issue** ou envie um **Pull Request**.
