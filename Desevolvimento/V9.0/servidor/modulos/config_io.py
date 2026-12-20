#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Importar / Exportar configurações - RRFS Servidores v4.0
v4.0: sem arquivos/HTML — o conteúdo trafega pelo RPC (o cliente
      salva/lê o JSON no computador do administrador).
      Categorias novas: 'rede_wifi' (só SSID/ordem; SENHAS NÃO saem
      do servidor) e 'hardware'. Tor/DNS foram removidos.
      A identidade Tox e as chaves dos clientes NUNCA são exportadas.
"""

import os
import json
import logging
from datetime import datetime

logger = logging.getLogger('RRFS.ConfigIO')

CATEGORIAS_DISPONIVEIS = [
    'ufw_regras', 'tox_servicos', 'av_config', 'hardware', 'rede_wifi',
]

_IGNORAR_NA_IMPORTACAO = {
    'av_config': ('instalado', 'ultimo_scan_completo',
                  'ultimo_scan_diario', 'ultimo_update_db'),
}


def _ler_json(path, padrao=None):
    try:
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
    except Exception as e:
        logger.error(f"_ler_json {path}: {e}")
    return padrao


def exportar_configuracoes(base_dir, categorias=None):
    try:
        categorias = categorias or CATEGORIAS_DISPONIVEIS
        d = os.path.join(base_dir, 'dados')
        cats = {}
        if 'ufw_regras' in categorias:
            regras = _ler_json(os.path.join(d, 'regras_ufw.json'), [])
            cats['ufw_regras'] = [r for r in regras
                                  if r.get('categoria') == 'usuario']
        if 'tox_servicos' in categorias:
            tox = _ler_json(os.path.join(d, 'tox', 'config.json'), None)
            if tox is not None:
                cats['tox_servicos'] = [
                    {k: v for k, v in s.items() if k != 'ativo'}
                    for s in tox.get('servicos', []) if not s.get('builtin')]
        if 'av_config' in categorias:
            cfg = _ler_json(os.path.join(d, 'av_config.json'), None)
            if cfg is not None:
                cfg.pop('scan_info', None)
                cats['av_config'] = cfg
        if 'hardware' in categorias:
            hw = _ler_json(os.path.join(d, 'hardware.json'), None)
            if hw is not None:
                cats['hardware'] = hw
        if 'rede_wifi' in categorias:
            rd = _ler_json(os.path.join(d, 'rede.json'), None)
            if rd is not None:
                cats['rede_wifi'] = [
                    {k: v for k, v in c.items()
                     if k not in ('id', 'senha')}
                    for c in rd.get('ordem', []) if c.get('tipo') == 'wifi']
        return {
            'sucesso': True,
            'conteudo': {'versao': '4.0',
                         'exportado_em': datetime.now().isoformat(
                             timespec='seconds'),
                         'sistema': 'RRFS Servidores', 'categorias': cats},
            'categorias': list(cats.keys()),
        }
    except Exception as e:
        logger.error(f"exportar_configuracoes: {e}")
        return {'sucesso': False, 'erro': str(e)}


def _carregar(conteudo):
    return conteudo if isinstance(conteudo, dict) else json.loads(conteudo)


def _resumo_item(cat, i):
    if cat == 'ufw_regras':
        return (f"{i.get('nome','?')} | {i.get('direcao','?')} "
                f"| porta {i.get('porta','?')}")
    if cat == 'tox_servicos':
        return (f"{i.get('nome','?')} | {i.get('tipo','?')} | "
                f"{i.get('host','')}:{i.get('porta','?')}")
    if cat == 'rede_wifi':
        return f"{i.get('ssid','?')} (senha deve ser digitada de novo)"
    return str(i)[:80]


def preview_importacao(conteudo):
    try:
        dados = _carregar(conteudo)
        out = {'sucesso': True, 'versao': dados.get('versao', '--'),
               'exportado_em': dados.get('exportado_em', '--'),
               'categorias': {}}
        for cat, val in dados.get('categorias', {}).items():
            if cat not in CATEGORIAS_DISPONIVEIS:
                continue
            if isinstance(val, list):
                out['categorias'][cat] = {
                    'total': len(val),
                    'itens': [_resumo_item(cat, i) for i in val[:5]]}
            else:
                out['categorias'][cat] = {'total': 1,
                                          'itens': [str(val)[:100]]}
        return out
    except (json.JSONDecodeError, TypeError):
        return {'sucesso': False, 'erro': 'Arquivo JSON inválido'}
    except Exception as e:
        return {'sucesso': False, 'erro': str(e)}


def importar_configuracoes(base_dir, conteudo, selecionadas,
                           firewall, tox, hardware):
    try:
        cats = _carregar(conteudo).get('categorias', {})
        d = os.path.join(base_dir, 'dados')
        res = {}
        for cat in selecionadas or []:
            if cat not in CATEGORIAS_DISPONIVEIS or cat not in cats:
                continue
            try:
                if cat == 'ufw_regras':
                    ok = err = 0
                    for r in cats[cat]:
                        r = dict(r)
                        r.pop('id', None)
                        x = firewall.adicionar_regra(
                            r, categoria='usuario', editavel=True)
                        ok, err = (ok + 1, err) if x.get('sucesso') \
                            else (ok, err + 1)
                    res[cat] = {'sucesso': True,
                                'mensagem': f'{ok} regras, {err} erros'}
                elif cat == 'tox_servicos':
                    res[cat] = tox.importar_servicos(cats[cat])
                elif cat == 'av_config':
                    ign = _IGNORAR_NA_IMPORTACAO.get(cat, ())
                    p = os.path.join(d, 'av_config.json')
                    atual = _ler_json(p, {}) or {}
                    atual.update({k: v for k, v in cats[cat].items()
                                  if k not in ign})
                    with open(p, 'w', encoding='utf-8') as f:
                        json.dump(atual, f, indent=2, ensure_ascii=False)
                    res[cat] = {'sucesso': True, 'mensagem': 'Importado'}
                elif cat == 'hardware':
                    for opc, val in cats[cat].items():
                        if opc in ('usb_armazenamento', 'usb_todos',
                                   'teclado', 'mouse', 'video'):
                            hardware.definir(opc, bool(val))
                    res[cat] = {'sucesso': True, 'mensagem': 'Aplicado'}
                elif cat == 'rede_wifi':
                    res[cat] = {
                        'sucesso': True,
                        'mensagem': 'Adicione cada rede em Rede → Wi-Fi '
                                    '(as senhas não são exportadas).'}
            except Exception as e:
                logger.error(f"importar {cat}: {e}")
                res[cat] = {'sucesso': False, 'erro': str(e)}
        return {'sucesso': True, 'resultados': res,
                'mensagem': f'{len(res)} categorias processadas'}
    except (json.JSONDecodeError, TypeError):
        return {'sucesso': False, 'erro': 'JSON inválido'}
    except Exception as e:
        logger.error(f"importar_configuracoes: {e}")
        return {'sucesso': False, 'erro': str(e)}
