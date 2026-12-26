# Segurança do desbloqueio remoto

A segurança com TPM não depende de o código ser secreto.

## Com TPM 2.0 / Intel PTT / AMD fTPM (UEFI)
O cliente só envia a chave se o TPM assinar o registro do boot e **cada item**
carregado estiver aprovado (firmware, GRUB, kernel, initramfs, linha do
kernel, comandos do GRUB). Não há botão para aceitar um boot que não confere.
Exceção: troca de hardware confirmada pelo administrador com a senha (o TPM do
computador antigo não pode ser conferido). Só confirme se foi você.

## TPM 2.0 só em SHA-1
Alguns firmwares só medem o boot no banco SHA-1. O funcionamento é o mesmo.
Forjar um boot exigiria um arquivo com o mesmo SHA-1 de um arquivo legítimo já
existente (segunda pré-imagem), o que não tem ataque prático conhecido. Há
ataques de colisão contra o SHA-1, por isso a margem é menor que em SHA-256.

## Sem TPM (ou com TPM 1.2)
O cliente confere o resumo dos arquivos do /boot. Isso detecta vírus e
alterações comuns, mas **quem tiver acesso físico e copiar o /boot consegue se
passar pelo servidor**. Nesse caso use liberação manual.

## Troca da chave automática
Depois de cada desbloqueio pelo cliente, o servidor ligado cria uma chave nova
e apaga a anterior. Uma chave capturada deixa de abrir o disco atual. Ela NÃO
protege contra quem tenha a chave antiga **e** uma cópia antiga do cabeçalho
LUKS (ou do disco), porque a chave mestra do volume não muda.
A senha do administrador nunca é trocada automaticamente.

## Rede de guardiões (opcional)
Um servidor pode liberar o disco de outro quando o cliente não responde.

- O guardião recebe uma chave própria (slots 8 a 23 do LUKS), nunca a senha.
  Ela é trocada depois de cada uso, pelo servidor já ligado.
- Só age após 180 s de pedidos sem resposta, e faz as mesmas conferências do
  cliente: TPM, política assinada, hash do /boot, hardware e roteador.
- Nunca aprova mudança. Na dúvida não envia nada e registra um alerta, que o
  cliente mostra quando abrir.
- Sem confirmação de que o servidor ligou, libera no máximo 3 vezes com TPM e
  1 vez sem TPM.

Riscos que você aceita ao ligar isto:
- Quem obtiver root em um guardião ligado tem as chaves dos discos que ele
  protege. Para usá-las ainda precisa do disco do outro servidor.
- A liberação deixa de depender do seu computador: um servidor levado junto
  com a rede (ou com o MAC do roteador imitado) pode abrir sozinho.
- Remover um guardião só completa quando os dois lados são alcançados. Se o
  servidor protegido foi roubado, remover no guardião é o que vale.
- Se o cliente liberou um servidor e, antes de renovar a identidade, ele
  reiniciar com o cliente fora, o guardião recusa (por cautela).

## O que NÃO é coberto
- Ataques físicos ao hardware (barramento de TPM separado, DMA, leitura da RAM
  de um servidor ligado).
- Invasor com root no servidor ligado.
- Falhas no firmware, no GRUB, no kernel ou no computador do administrador.


