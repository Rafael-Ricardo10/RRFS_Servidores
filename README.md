# 🛡️ RRFS-Servidores

Sistema para **gerenciar servidores Debian ou derivados** (Ubuntu, Mint, Raspberry Pi OS etc.), com foco em **segurança** e **acesso remoto de qualquer lugar do mundo**, sem precisar de IP público nem de domínio.

**Versão atual: V11.0**

---

## 🆕 Novidades da V11.0

**Desbloqueio remoto do disco**
- 🔏 **Verificação do boot pelo TPM 2.0 / Intel PTT / AMD fTPM:** o cliente só envia a chave se cada item carregado no boot estiver aprovado.
- 🧾 **Sem TPM**, o cliente confere o resumo (hash) dos arquivos do `/boot` antes de liberar.
- 📦 Atualizações de kernel feitas pelo sistema são reconhecidas, mesmo com o cliente fechado.
- 🔁 **Chave automática trocada depois de cada desbloqueio**, com botão para ver a chave atual (para abrir o HD em um case USB).
- ⏱️ **Troca de hardware:** o cliente pergunta se foi você. Sem confirmação com senha em 1 minuto, ele bloqueia o servidor.
- 🖥️ Desbloqueio remoto para **vários servidores** no mesmo cliente.

**Sistema**
- 🦠 **Antivírus automático**, com proteção em tempo real.
- 🔋 **Economia de energia** (TLP), opcional, com alta potência quando há trabalho.
- 👥 Aba **Usuários**: criar, remover, trocar senha e definir permissões.
- 🪟 O cliente abre em **janela própria**, como um aplicativo, e o painel local é protegido.

> ⚠️ **Atualizando da V10.0:** faça com alguém perto do servidor, com a senha do LUKS e um backup. Desative o desbloqueio remoto, atualize o servidor e o cliente e ative de novo. Siga o [`LEIA-ME.txt`](LEIA-ME.txt).

---

## 🚀 O que o sistema faz

- 🔥 **Firewall (UFW)** que nega entrada e saída por padrão e repara as próprias regras
- 💽 **Disco criptografado (LUKS)** com desbloqueio remoto e troca de senha
- 🦠 **Antivírus (ClamAV)** e 🧱 **AppArmor**
- 🔒 **Proteção física:** bloqueio de USB, teclado, mouse e vídeo
- 🔋 **Energia:** economia com o servidor ocioso
- 👥 **Usuários** do Debian
- 📁 **Arquivos**, serviços do Debian e logs
- 🔄 **Atualizações** e rede (cabo/Wi-Fi)
- 🖥️ **Vários servidores** no mesmo cliente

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

- O cliente é pareado com o **ID RRFS** do servidor, mostrado pelo instalador.
- O **primeiro cliente** é autorizado no pareamento. **Faça o seu logo após instalar** e não compartilhe o ID RRFS.
- Os clientes seguintes ficam **pendentes** até um cliente já autorizado aprovar.

---

## 💽 Desbloqueio remoto do disco

Funciona com Debian instalado com **LUKS**, com ou sem LVM, e `/boot` sem criptografia.

### Como funciona

1. O servidor liga e, antes de abrir o disco, conecta à rede.
2. Um pequeno programa em C, compilado no próprio servidor, chama o seu cliente pelo Tox.
3. O cliente **confere o pedido e o boot** e envia a liberação.
4. O disco abre e o sistema inicia.

A **senha do LUKS digitada no local sempre continua valendo**. O cliente precisa estar **aberto** para receber o pedido.

### Duas formas de liberar

| Forma | Como funciona |
|---|---|
| **Manual** | Você digita a senha do LUKS no cliente. A senha não é guardada. |
| **Automática** (opcional) | O cliente guarda uma **chave separada**, trocada depois de cada desbloqueio. Sua senha do LUKS não é usada. |

> 🔑 **Guarde sua senha do LUKS fora do computador do cliente.** Se esse computador quebrar, é ela que abre o disco.

### Proteção com e sem TPM

| | Com TPM 2.0 / PTT / fTPM (UEFI) | Sem TPM (ou TPM 1.2) |
|---|---|---|
| O que é conferido | Firmware, GRUB, kernel, initramfs e linha de comando, assinados pelo TPM | Resumo dos arquivos do `/boot` |
| `/boot` alterado | Liberação recusada | Liberação recusada |
| Atacante que copia o `/boot` e imita o servidor | Não tem o TPM do servidor | **Consegue se passar pelo servidor** |
| Recomendação | Manual ou automática | **Manual** |

### ⚠️ Limites de segurança

Leia antes de confiar o sistema a dados importantes (detalhes em [`SEGURANCA.md`](SEGURANCA.md)):

- O `/boot` **não é criptografado**. Quem tiver o disco pode ler o programa de boot e as senhas Wi-Fi usadas nele.
- Não cobre ataques físicos ao hardware, leitura da RAM de um servidor ligado, invasor com root nem falhas de firmware, GRUB ou kernel.
- A troca de chave não protege contra quem tenha uma chave antiga **e** uma cópia antiga do disco.
- Se o servidor for levado **junto com o roteador**, a liberação automática pode abrir o disco.
- Se o servidor for roubado, **não libere** pelo cliente.
- Testado em máquina virtual. **Ainda não testado com TPM físico, Secure Boot nem Wi-Fi no boot.**
- O projeto **não passou por auditoria de segurança independente**.

### Requisitos do boot

- Rede com **DHCP** (IP fixo não é suportado).
- Wi-Fi **WPA2 ou aberto**. Não funciona com Wi-Fi somente WPA3, rede corporativa com usuário ou página de login.
- Para usar o TPM: **UEFI** e TPM ligado na BIOS. Coloque também uma senha na BIOS.
- Atualizações de BIOS ou mudanças no Secure Boot fazem o cliente recusar. Digite a senha no local, desative e ative de novo.

---

## 🦠 Antivírus

- Instala, baixa o banco de vírus e liga a proteção em tempo real **sozinho**.
- Vigia `/home`, `/root`, `/tmp`, `/var/tmp`, `/DATA` e pastas que você adicionar. Arquivos acima de 25 MB não são verificados em tempo real.
- Arquivos infectados vão para a **quarentena**.
- Usa cerca de **1,3 GB de RAM**. Com menos de 3 GB, ficam só as varreduras agendadas.
- Se você desligar, ele não religa sozinho.

---

## 🔋 Economia de energia

Desativada por padrão. Útil para servidores com **energia solar** ou que passam muito tempo ociosos.

- Instala `tlp` e `tlp-rdw`.
- Ocioso: economiza. CPU ou placa de vídeo em uso (por exemplo, Ollama): libera a alta potência.
- **A rede não entra em economia** e o servidor **nunca é suspenso**.
- O cliente mostra modo atual, processador, frequência, uso e placa de vídeo.
- O resultado depende do hardware.

---

## 📁 Organização do projeto

| Pasta | Função | Onde usar |
|---|---|---|
| **`cliente`** | Acessa o servidor à distância (RRFS Cliente) | No computador que você usa para se conectar |
| **`servidor`** | Instala o sistema e gerencia o servidor | No servidor Debian (ou derivado) |

### Como usar

1. No servidor, entre na pasta **`servidor`** e rode `sudo bash instalar.sh`.
2. Instale a pasta **`cliente`** no seu computador.
3. No cliente, cole o **ID RRFS** mostrado pelo instalador.
4. Se quiser, na aba **Disco**, ative o desbloqueio remoto.
5. Faça o primeiro reinício **com alguém perto do servidor** e siga os testes do [`LEIA-ME.txt`](LEIA-ME.txt).

> 🔑 Cada instalação cria suas próprias identidades. **Nunca publique** as pastas `dados/` e `dados_tox_cliente/`, logs, tokens nem arquivos de `/etc/rrfs-luks`.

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
