# 🛡️ RRFS-Servidores

Sistema para **gerenciar servidores Debian ou derivados** (Ubuntu, Mint, Raspberry Pi OS etc.), com **segurança** e **acesso remoto de qualquer lugar do mundo**, sem precisar de IP público nem de domínio.

**Versão atual: v9.0**

---

## 🚀 O que o sistema faz

Com ele você configura e gerencia no servidor:

- 🔥 **Firewall (UFW)** com regras automáticas que se reparam sozinhas
- 🦠 **Antivírus**
- 🧱 **AppArmor**
- 💽 **Criptografia de disco (LUKS)** com **desbloqueio automático preso ao hardware**
- 🔒 **TPM 2.0**: detectado e usado automaticamente quando existe
- 🖥️ **Vários servidores** no mesmo cliente, com resumo de estado de cada um
- 🔄 **Atualizações**, rede (cabo/Wi-Fi) e aprovação de clientes

---

## 🌍 Acesso remoto pela rede Tox

O acesso remoto usa o protocolo **[Tox](https://tox.chat/)**, que é descentralizado e criptografado, com uma **segunda camada de criptografia** própria do sistema. Você acessa o servidor de **qualquer lugar do mundo, de forma segura**.

O sistema cria um **túnel TCP genérico** pela rede Tox, e você pode acessar vários serviços do servidor por esse túnel.

### Vantagens

- ✅ **Sem IP público**
- ✅ **Sem domínio**
- ✅ **Sem abrir portas no roteador**
- ✅ Funciona para **servidores domésticos**
- ✅ Acesso de qualquer lugar do mundo
- ✅ Comunicação criptografada em duas camadas

---

## 🔐 Segurança e controle de acesso

### Login no sistema

O login do sistema é feito pelo **usuário root do Debian**.

### Autorização do acesso remoto

Ninguém acessa o servidor sem permissão:

1. O **cliente** precisa ter a **chave** de acesso.
2. No **servidor**, o **administrador precisa aceitar** esse cliente.
3. Sem a aprovação do administrador, o acesso **não é liberado**.

### Firewall automático

O firewall fica em **negar entrada e saída por padrão**. O sistema **cria e repara sozinho** as regras necessárias ao seu funcionamento. O usuário pode **adicionar novas regras** quando quiser.

---

## 💽 Disco criptografado com desbloqueio automático

Funciona com Debian instalado com **LVM criptografado (LUKS)**, com `/boot` sem criptografia.

- O servidor **reinicia sozinho**, sem ninguém digitar a senha no local.
- A chave de desbloqueio é **derivada do hardware** (IDs da placa, serial do disco e um segredo de 256 bits na NVRAM UEFI). Disco roubado ou clonado em **outro hardware pede a senha**.
- **Modo mudança de hardware**: permite trocar placa ou mover o HD sem ir ao local.
- **Proteção do GRUB** por senha.
- **Detector de adulteração**: se o Secure Boot ou as chaves da placa mudarem, o desbloqueio automático é **revogado** e o boot passa a pedir a senha.
- A senha original do LUKS **sempre continua valendo**.

### Compatível com Legacy, UEFI e TPM

O sistema **detecta sozinho** o modo de boot e se há TPM 2.0 (instalando o `tpm2-tools` quando necessário):

| Cenário | Nível |
|---|---|
| UEFI + Secure Boot + TPM | **Forte** |
| UEFI sem Secure Boot + TPM | Boa |
| BIOS Legacy + TPM | Média |
| Sem TPM (UEFI, segredo na NVRAM) | Média |
| Sem TPM (Legacy, só IDs) | Fraca |
| Desbloqueio desligado | Senha manual |

O **RRFS Cliente mostra o nível de segurança atual** de cada servidor e sugere os próximos passos para melhorar. Se o TPM deixar de abrir (BIOS ou boot alterados), o servidor pede a senha com segurança.

> ⚠️ Em BIOS Legacy o TPM protege menos. Para o máximo de proteção, use **UEFI + Secure Boot + TPM**.

---

## 📁 Organização do projeto

| Pasta | Função | Onde usar |
|---|---|---|
| **`cliente`** | Acessa o servidor à distância (RRFS Cliente) | No computador que você usa para se conectar |
| **`servidor`** | Instala o sistema e gerencia o servidor | No servidor Debian (ou derivado) |

### Como usar (resumo)

1. Instale a pasta **`servidor`** no servidor que você quer gerenciar.
2. Instale a pasta **`cliente`** no computador de onde você vai acessar.
3. Conecte o cliente ao servidor pela rede Tox.
4. No servidor, o administrador **aceita o cliente**.
5. Gerencie o servidor e, se quiser, ative o desbloqueio automático do disco.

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
