# Segurança do desbloqueio remoto

A segurança com TPM não depende de o código ser secreto.

## Com TPM 2.0 / Intel PTT / AMD fTPM (UEFI)
O cliente só envia a chave se o TPM assinar o registro do boot e **cada item**
carregado estiver aprovado (firmware, GRUB, kernel, initramfs, linha do
kernel, comandos do GRUB). Não há botão para aceitar um boot que não confere.
Exceção: troca de hardware confirmada pelo administrador com a senha (o TPM do
computador antigo não pode ser conferido). Só confirme se foi você.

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

## O que NÃO é coberto
- Ataques físicos ao hardware (barramento de TPM separado, DMA, leitura da RAM
  de um servidor ligado).
- Invasor com root no servidor ligado.
- Falhas no firmware, no GRUB, no kernel ou no computador do administrador.

