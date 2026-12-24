#!/usr/bin/env python3
"""Gera um relatório forense em .docx a partir de uma imagem E01.

Utilização:  python relatorio_forense.py [imagem.E01] [--carving] [--examinador NOME] [--caso REF] [--pesquisa-imagem] [--versao] [--extrair-eliminados] [--destino CAMINHO]

Legenda:
carving = processo de extracção de ficheiros e pastas, incluindo os eliminados
examinador = nome do examinador que está a criar o relatório e a validar os dados
caso = nome/número do caso referente à imagem analisada
pesquisa-imagem = pesquisa urls e emails em toda a imagem (fica muito mais lento)
versao = mostra a versão da aplicação
extrair-eliminados = extrai todos os ficheiros eliminados (que for possível extrair)
destino = cria a pasta com o relatório/ficheiros/ficheiros eliminados no CAMINHO que indicar (ex. E:\casos)

Dependências: ler LEIA-ME.txt

© Rui Pinto 2026 - Licença: CC BY-NC-ND 4.0
"""
import argparse, csv, glob, hashlib, html, io, json, os, platform, re, shutil, sqlite3, subprocess, sys, tempfile, time, unicodedata, urllib.parse
from collections import Counter
from datetime import datetime, timedelta, timezone
from importlib import metadata
from contextlib import contextmanager

BLOCO = 4 * 1024 * 1024          # tamanho de leitura (4 MiB)
LIMITE_LINHAS = 200              # linhas máximas por tabela no relatório
LIMITE_HASH = 100 * 1024 * 1024  # não calcular hash de ficheiros maiores
ASSINATURAS = {".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff", ".png": b"\x89PNG",
               ".gif": b"GIF8", ".pdf": b"%PDF", ".zip": b"PK", ".docx": b"PK",
               ".xlsx": b"PK", ".exe": b"MZ", ".dll": b"MZ"}
EXECUTAVEIS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".msi"}
CARIMBO = datetime.now().strftime("%Y%m%d_%H%M%S")
APLICACAO = "Relatório Forense"
VERSAO = "v1.01.003-20261224"
COPYRIGHT = "(c) Rui Pinto 2026"
SCRIPT = os.path.abspath(__file__)  # caminho do script, guardado antes de mudar de pasta
UNIDADE_DATAS = "UTC"  # alterada para cada volume FAT/exFAT
OPCOES = {}  # opções da linha de comando, partilhadas pelas funções
EXTENSOES_METADADOS = {".jpg", ".jpeg", ".png", ".tif", ".heic", ".gif", ".pdf", ".doc", ".docx",
                       ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".mp3", ".mp4", ".mov", ".avi",
                       ".exe", ".dll", ".lnk", ".eml", ".msg", ".zip"}
FALHAS = Counter()  # número de falhas por passo da análise

print(f"\n{APLICACAO} ({VERSAO}) - {COPYRIGHT}\n")
try:
    import magic, mimetypes
    import pyewf, pytsk3
    from evtx import PyEvtxParser
    import msoffcrypto, py7zr, rarfile, zipfile
    from pypdf import PdfReader
    import logging
    logging.getLogger("pypdf").setLevel(logging.ERROR)  # oculta avisos de PDF mal formados
    from docx import Document
    from docx.shared import Pt, Inches, Cm
    from docx.enum.text import WD_TAB_ALIGNMENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from regipy.registry import RegistryHive
    import bz2, gzip, lzma, tarfile
    from email import message_from_bytes, policy as politica_email
    from striprtf.striprtf import rtf_to_text
    import extract_msg
except ImportError as erro:
    sys.exit(f"Falta uma dependência: {erro.name}. Consulte o topo do ficheiro.")


def registar_falha(passo, caminho, erro):
    """Conta a falha e grava os detalhes no ficheiro .log."""
    FALHAS[passo] += 1
    logging.warning("[%s] %s: %s: %s", passo, caminho, type(erro).__name__, erro)


class ImagemEWF(pytsk3.Img_Info):
    """Permite ao The Sleuth Kit ler a imagem E01 (só em modo de leitura)."""
    def __init__(self, manipulador):
        self.manipulador = manipulador
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, deslocamento, tamanho):
        self.manipulador.seek(deslocamento)
        return self.manipulador.read(tamanho)

    def get_size(self):
        return self.manipulador.get_media_size()


def formatar_data(segundos):
    if not segundos:
        return "-"
    try:
        return datetime.fromtimestamp(segundos, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError):
        return "inválida"


def limpar(valor):
    """Remove caracteres que o XML do Word não aceita."""
    return re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd]", "?", str(valor))


def verificar_integridade(manipulador):
    """Recalcula os hashes do conteúdo e compara-os com os guardados na E01."""
    calculados = {"MD5": hashlib.md5(), "SHA1": hashlib.sha1(), "SHA256": hashlib.sha256()}
    total, lidos = manipulador.get_media_size(), 0
    manipulador.seek(0)
    while lidos < total:
        dados = manipulador.read(min(BLOCO, total - lidos))
        if not dados:
            break
        for resumo in calculados.values():
            resumo.update(dados)
        lidos += len(dados)
        barra_progresso("Integridade", lidos, total)
    print()
    try:
        guardados = manipulador.get_hash_values() or {}
    except (IOError, AttributeError):
        guardados = {}
    linhas = []
    for nome, resumo in calculados.items():
        original, actual = guardados.get(nome), resumo.hexdigest()
        if original is None:
            estado = "Sem valor de referência"
        else:
            estado = "CORRESPONDE" if original.lower() == actual else "NÃO CORRESPONDE"
        linhas.append((nome, actual, original or "-", estado))
    return linhas, lidos == total


def ler_ficheiro(sistema, caminho, destino):
    """Extrai um ficheiro da imagem para um ficheiro temporário."""
    objecto = sistema.open(caminho)
    tamanho, posicao = objecto.info.meta.size, 0
    with open(destino, "wb") as saida:
        while posicao < tamanho:
            dados = objecto.read_random(posicao, min(BLOCO, tamanho - posicao))
            if not dados:
                break
            saida.write(dados)
            posicao += len(dados)


def percorrer(sistema):
    """Percorre o sistema de ficheiros, incluindo entradas eliminadas."""
    pilha, visitados = [("", sistema.open_dir(path="/"))], set()
    while pilha:
        base, directorio = pilha.pop()
        for entrada in directorio:
            try:
                nome = entrada.info.name.name.decode("utf-8", "replace")
                meta = entrada.info.meta
                if nome in (".", "..") or meta is None:
                    continue
                caminho = f"{base}/{nome}"
                eliminado = bool(entrada.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
                if meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                    if meta.addr not in visitados:
                        visitados.add(meta.addr)
                        pilha.append((caminho, entrada.as_directory()))
                elif meta.type == pytsk3.TSK_FS_META_TYPE_REG:
                    yield entrada, caminho, meta, eliminado
            except (IOError, RuntimeError) as erro:
                registar_falha("percorrer", base, erro)
                continue


ESPERADO = {".jpg": "JPEG", ".jpeg": "JPEG", ".png": "PNG", ".gif": "GIF", ".pdf": "PDF",
            ".zip": "ZIP", ".docx": "Word (ZIP/OOXML)", ".xlsx": "Excel (ZIP/OOXML)",
            ".exe": "Executável Windows", ".dll": "Executável Windows", ".txt": "Texto"}
TIPOS_POR_ASSINATURA = [(b"\xff\xd8\xff", "JPEG"), (b"\x89PNG", "PNG"), (b"GIF8", "GIF"),
                        (b"%PDF", "PDF"), (b"PK", "ZIP ou Office (docx, xlsx, pptx)"),
                        (b"MZ", "Executável Windows (exe, dll)"),
                        (b"\xd0\xcf\x11\xe0", "Office antigo (doc, xls) ou contentor OLE"),
                        (b"7z\xbc\xaf", "7z"), (b"Rar!", "RAR"), (b"\x1f\x8b", "gzip")]


def identificar_conteudo(cabecalho):
    for assinatura, nome in TIPOS_POR_ASSINATURA:
        if cabecalho.startswith(assinatura):
            return nome
    return "Não identificado (texto, dados ou formato não catalogado)"


def analisar_ficheiros(sistema):
    registos, discrepancias = [], []
    iniciar_passo("Inventario de ficheiros")
    for entrada, caminho, meta, eliminado in percorrer(sistema):
        if registos and len(registos) % 10000 == 0:
            logging.info("Inventário: %d ficheiros encontrados até agora (último: %s)",
                         len(registos), caminho)
        extensao = os.path.splitext(caminho)[1].lower()
        registo = {"inode": meta.addr, "alterado": meta.ctime, "caminho": caminho, "tamanho": meta.size,
                   "extensao": extensao or "(sem)", "modificado": meta.mtime, "acedido": meta.atime,
                   "criado": getattr(meta, "crtime", 0), "eliminado": eliminado, "sha256": "-"}
        try:
            cabecalho = entrada.read_random(0, min(8, meta.size)) if meta.size else b""
            esperado = ASSINATURAS.get(extensao)
            suspeito = bool(cabecalho) and (
                (esperado and not cabecalho.startswith(esperado))
                or (cabecalho.startswith(b"MZ") and extensao in (".txt", ".jpg", ".png", ".pdf")))
            if (suspeito or eliminado or extensao in EXECUTAVEIS) and 0 < meta.size <= LIMITE_HASH:
                resumo, posicao = hashlib.sha256(), 0
                while posicao < meta.size:
                    dados = entrada.read_random(posicao, min(BLOCO, meta.size - posicao))
                    if not dados:
                        break
                    resumo.update(dados)
                    posicao += len(dados)
                registo["sha256"] = resumo.hexdigest()
            if suspeito:
                discrepancias.append((caminho, ESPERADO.get(extensao, extensao),
                                      identificar_conteudo(cabecalho), cabecalho.hex(" "),
                                      registo["sha256"]))
        except (IOError, RuntimeError) as erro:
            registar_falha("assinatura e hash", caminho, erro)
        registos.append(registo)
        logging.info("Inventário concluído: %d ficheiros, %d eliminados, %d com assinatura divergente",
                     len(registos), sum(1 for r in registos if r["eliminado"]), len(discrepancias))
    return registos, discrepancias


def artefactos_windows(sistema, registos, pasta):
    """Sistema operativo, utilizadores, dispositivos USB e histórico de navegação."""
    iniciar_passo("Artefactos do Windows (Registo, USB, historico)")
    sistema_info, usb, historico, avisos = [], [], [], []
    mapa = {r["caminho"].lower(): r["caminho"] for r in registos if not r["eliminado"]}

    def abrir_colmeia(nome):
        caminho = mapa.get(f"/windows/system32/config/{nome}")
        if not caminho:
            return None
        destino = os.path.join(pasta, nome)
        ler_ficheiro(sistema, caminho, destino)
        return RegistryHive(destino)

    try:
        colmeia = abrir_colmeia("software")
        if colmeia:
            chave = colmeia.get_key(r"\Microsoft\Windows NT\CurrentVersion")
            for campo in ("ProductName", "CurrentBuild", "RegisteredOwner", "InstallDate"):
                valor = chave.get_value(campo)
                if campo == "InstallDate" and valor:
                    valor = formatar_data(valor)
                sistema_info.append((campo, valor or "-"))
    except Exception as erro:  # colmeias danificadas não devem parar a análise
        avisos.append(f"Colmeia SOFTWARE: {erro}")
    try:
        colmeia = abrir_colmeia("system")
        if colmeia:
            conjunto = f"\\ControlSet{colmeia.get_key(chr(92) + 'Select').get_value('Current'):03d}"
            chave = colmeia.get_key(conjunto + r"\Control\ComputerName\ComputerName")
            sistema_info.append(("Nome do computador", chave.get_value("ComputerName")))
            for dispositivo in colmeia.get_key(conjunto + r"\Enum\USBSTOR").iter_subkeys():
                for serie in dispositivo.iter_subkeys():
                    usb.append((dispositivo.name, serie.name))
    except Exception as erro:
        avisos.append(f"Colmeia SYSTEM / USB: {erro}")
    utilizadores = sorted({c.split("/")[2] for c in mapa.values()
                           if c.lower().startswith("/users/") and c.count("/") > 2})
    padrao = r"/users/([^/]+)/appdata/local/(google/chrome|microsoft/edge)/user data/[^/]+/history"
    for indice, (minusculas, caminho) in enumerate(mapa.items()):
        encontrado = re.fullmatch(padrao, minusculas)
        if not encontrado:
            continue
        try:
            destino = os.path.join(pasta, f"historico_{indice}.db")
            ler_ficheiro(sistema, caminho, destino)
            ligacao = sqlite3.connect(destino)
            consulta = "SELECT url, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 100"
            for url, visitas, instante in ligacao.execute(consulta):
                data = datetime(1601, 1, 1) + timedelta(microseconds=instante)
                historico.append((f"{data:%Y-%m-%d %H:%M:%S}", encontrado[1], url[:150], visitas))
            ligacao.close()
        except Exception as erro:
            avisos.append(f"Histórico {caminho}: {erro}")
    return sistema_info, utilizadores, usb, historico, avisos


# (registo, ID do evento) -> descrição
EVENTOS = {
    ("security", 4624): "Início de sessão com êxito",
    ("security", 4625): "Início de sessão falhado",
    ("security", 4648): "Início de sessão com credenciais explícitas",
    ("security", 4616): "Hora do sistema alterada",
    ("security", 4698): "Tarefa agendada criada",
    ("security", 4720): "Conta de utilizador criada",
    ("security", 4726): "Conta de utilizador eliminada",
    ("security", 4732): "Membro adicionado a um grupo local",
    ("security", 1102): "REGISTO DE SEGURANÇA APAGADO",
    ("system", 104): "REGISTO DE EVENTOS APAGADO",
    ("system", 6005): "Serviço de eventos iniciado (arranque)",
    ("system", 6006): "Serviço de eventos parado (encerramento)",
    ("system", 6008): "Encerramento inesperado",
    ("system", 7045): "Serviço instalado",
    ("rdp", 21): "Sessão de ambiente de trabalho remoto iniciada",
    ("rdp", 25): "Sessão de ambiente de trabalho remoto retomada",
}
REGISTOS_EVENTOS = {
    "security": "security.evtx",
    "system": "system.evtx",
    "rdp": "microsoft-windows-terminalservices-localsessionmanager%4operational.evtx",
}
TIPOS_SESSAO = {"2": "Interactiva", "3": "Rede", "7": "Desbloqueio",
                "10": "Remota (RDP)", "11": "Credenciais em cache"}


def analisar_eventos(sistema, registos, pasta, rotulo, csv_eventos):
    """Extrai os eventos relevantes dos registos do Windows."""
    mapa = {r["caminho"].lower(): r["caminho"] for r in registos if not r["eliminado"]}
    encontrados, avisos = [], []
    for registo, ficheiro in REGISTOS_EVENTOS.items():
        caminho = mapa.get(f"/windows/system32/winevt/logs/{ficheiro}")
        if not caminho:
            avisos.append(f"Registo não encontrado: {ficheiro}")
            continue
        print(f"  A analisar o registo {ficheiro}...")
        try:
            destino = os.path.join(pasta, f"{registo}.evtx")
            ler_ficheiro(sistema, caminho, destino)
            for linha in PyEvtxParser(destino).records_json():
                evento = json.loads(linha["data"])["Event"]
                identificador = evento["System"]["EventID"]
                if isinstance(identificador, dict):
                    identificador = identificador.get("#text")
                identificador = int(identificador)
                if (registo, identificador) not in EVENTOS:
                    continue
                dados = evento.get("EventData") or evento.get("UserData") or {}
                if "UserData" in evento and not evento.get("EventData"):
                    dados = next((v for v in dados.values() if isinstance(v, dict)), {})
                utilizador = (dados.get("TargetUserName") or dados.get("User")
                              or dados.get("SubjectUserName") or "-")
                origem = dados.get("IpAddress") or dados.get("Address") or "-"
                tipo = str(dados.get("LogonType", ""))
                # Ignora o ruído das contas internas e dos serviços
                if identificador == 4624 and (
                        tipo not in TIPOS_SESSAO or str(utilizador).endswith("$")
                        or str(utilizador).startswith(("DWM-", "UMFD-", "SYSTEM", "ANONYMOUS"))):
                    continue
                detalhe = TIPOS_SESSAO.get(tipo, "")
                if identificador == 7045:
                    detalhe = f"{dados.get('ServiceName')}: {dados.get('ImagePath')}"
                elif identificador == 4698:
                    detalhe = dados.get("TaskName", "")
                elif identificador == 4732:
                    detalhe = f"Grupo: {utilizador}; membro: {dados.get('MemberSid')}"
                encontrados.append((linha["timestamp"][:19], identificador,
                                    EVENTOS[(registo, identificador)], str(utilizador),
                                    str(origem), str(detalhe)[:200]))
        except Exception as erro:  # um registo danificado não deve parar a análise
            avisos.append(f"{ficheiro}: leitura incompleta ({erro})")
    encontrados.sort(reverse=True)
    for evento in encontrados:
        csv_eventos.writerow([rotulo, *evento])
    cabecalhos = ["Data (UTC)", "ID", "Evento", "Utilizador", "Origem", "Detalhe"]
    falhas = Counter((e[3], e[4]) for e in encontrados if e[1] == 4625)
    sessoes = [e for e in encontrados if e[1] in (4624, 21, 25)]
    criticos = [e for e in encontrados if e[1] not in (4624, 4625, 21, 25, 6005, 6006)]
    energia = [e for e in encontrados if e[1] in (6005, 6006, 6008)]
    seccoes = [
        ("Eventos: resumo", ["Evento", "Quantidade"],
         Counter(e[2] for e in encontrados).most_common()),
        ("Eventos de relevo", cabecalhos, criticos),
        ("Inícios de sessão falhados (10 ou mais sugerem força bruta)",
         ["Utilizador", "Origem", "Tentativas"],
         [(u, o, n) for (u, o), n in falhas.most_common()]),
        ("Inícios de sessão com êxito", cabecalhos, sessoes),
        ("Arranques e encerramentos", cabecalhos, energia),
    ]
    return seccoes, avisos


def data_filetime(valor):
    """Converte um FILETIME do Windows (8 bytes) em texto."""
    instante = int.from_bytes(valor, "little")
    if instante in (0, 0x7FFFFFFFFFFFFFFF):
        return "-"
    return f"{datetime(1601, 1, 1) + timedelta(microseconds=instante // 10):%Y-%m-%d %H:%M:%S}"


def contas_locais(sistema, mapa, pasta):
    """Lê as contas locais a partir da colmeia SAM."""
    caminho = mapa.get("/windows/system32/config/sam")
    if not caminho:
        return []
    destino = os.path.join(pasta, "sam")
    ler_ficheiro(sistema, caminho, destino)
    contas = []
    for chave in RegistryHive(destino).get_key(r"\SAM\Domains\Account\Users").iter_subkeys():
        if chave.name == "Names":
            continue
        valores = {v.name: v.value for v in chave.iter_values()}
        f, v = (bytes.fromhex(x) if isinstance(x, str) else x
                for x in (valores["F"], valores["V"]))
        inicio = 0xCC + int.from_bytes(v[0x0C:0x10], "little")
        nome = v[inicio:inicio + int.from_bytes(v[0x10:0x14], "little")].decode("utf-16-le", "replace")
        contas.append((nome, int(chave.name, 16),
                       "Desactivada" if f[56] & 1 else "Activa",
                       data_filetime(f[8:16]), data_filetime(f[24:32]),
                       int.from_bytes(f[66:68], "little")))
    return contas


def analisar_utilizadores(sistema, registos, pasta, rotulo, csv_utilizadores):
    """Lista as contas e os ficheiros alterados em cada perfil."""
    iniciar_passo("Contas e perfis de utilizador")
    mapa = {r["caminho"].lower(): r["caminho"] for r in registos if not r["eliminado"]}
    avisos = []
    try:
        contas = contas_locais(sistema, mapa, pasta)
    except Exception as erro:
        contas = []
        avisos.append(f"Colmeia SAM: {erro}")
    perfis = {}
    for r in registos:
        partes = r["caminho"].split("/")
        if len(partes) > 3 and partes[1].lower() in ("users", "home", "documents and settings"):
            perfis.setdefault(partes[2], []).append(r)
    resumo, recentes, por_utilizador = [], [], []
    for utilizador, ficheiros in sorted(perfis.items()):
        ficheiros.sort(key=lambda r: r["modificado"], reverse=True)
        relevantes = []
        for r in ficheiros:
            caminho = r["caminho"].lower()
            if "/appdata/roaming/microsoft/windows/recent/" in caminho and caminho.endswith(".lnk"):
                recentes.append((utilizador, os.path.basename(r["caminho"])[:-4],
                                 formatar_data(r["modificado"])))
            # Exclui o que é escrito automaticamente pelo sistema e pelas aplicações
            if "/appdata/" in caminho or os.path.basename(caminho).startswith(("ntuser", "desktop.ini")):
                continue
            criado = r["criado"]
            nota = "Copiado ou transferido?" if criado and criado > r["modificado"] else ""
            linha = (formatar_data(r["modificado"]), formatar_data(criado), r["caminho"],
                     "Eliminado" if r["eliminado"] else "Existente", nota)
            relevantes.append(linha)
            csv_utilizadores.writerow([rotulo, utilizador, *linha])
        resumo.append((utilizador, len(relevantes), relevantes[0][0] if relevantes else "-"))
        por_utilizador.append((f"Ficheiros alterados no perfil: {utilizador} (30 mais recentes)",
                               ["Modificado (UTC)", "Criado (UTC)", "Caminho", "Estado", "Observação"],
                               relevantes[:30]))
    seccoes = [
        ("Contas locais (SAM)", ["Nome", "RID", "Estado", "Último início de sessão (UTC)",
                                 "Palavra-passe alterada (UTC)", "N.º de sessões"], contas),
        ("Perfis de utilizador", ["Utilizador", "Ficheiros", "Última modificação (UTC)"], resumo),
        ("Ficheiros abertos recentemente", ["Utilizador", "Ficheiro", "Data do atalho (UTC)"],
         sorted(recentes, key=lambda x: x[2], reverse=True)),
    ]
    return seccoes + por_utilizador, avisos



class FicheiroDaImagem(io.RawIOBase):
    """Apresenta um ficheiro da imagem como um ficheiro normal, sem o extrair."""
    def __init__(self, sistema, inode):
        self.objecto = sistema.open_meta(inode=inode)
        self.tamanho, self.posicao = self.objecto.info.meta.size, 0


    def readable(self):
        return True


    def seekable(self):
        return True


    def seek(self, deslocamento, origem=0):
        base = (0, self.posicao, self.tamanho)[origem]
        self.posicao = max(0, base + deslocamento)
        return self.posicao


    def readinto(self, destino):
        quantidade = min(len(destino), self.tamanho - self.posicao)
        if quantidade <= 0:
            return 0
        dados = self.objecto.read_random(self.posicao, quantidade)
        destino[:len(dados)] = dados
        self.posicao += len(dados)
        return len(dados)



def tipo_de_proteccao(ficheiro):
    """Devolve a descrição da protecção, ou None se o ficheiro não estiver protegido."""
    cabecalho = ficheiro.read(8)
    ficheiro.seek(0)
    if cabecalho.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(ficheiro) as arquivo:
            if any(e.flag_bits & 1 for e in arquivo.infolist()):
                return "ZIP cifrado"
    elif cabecalho.startswith(b"\xd0\xcf\x11\xe0"):
        try:
            if msoffcrypto.OfficeFile(ficheiro).is_encrypted():
                return "Documento Office cifrado"
        except msoffcrypto.exceptions.FileFormatError:
            return None  # contentor OLE que não é um documento Office
    elif cabecalho.startswith(b"%PDF"):
        leitor = PdfReader(ficheiro)
        if leitor.is_encrypted:
            if leitor.decrypt(""):
                return "PDF com restrições (abre sem palavra-passe)"
            return "PDF que exige palavra-passe"
    elif cabecalho.startswith(b"7z\xbc\xaf\x27\x1c"):
        try:
            with py7zr.SevenZipFile(ficheiro) as arquivo:
                if arquivo.needs_password():
                    return "7z cifrado"
        except py7zr.exceptions.PasswordRequired:
            return "7z cifrado (incluindo os nomes)"
    elif cabecalho.startswith(b"Rar!"):
        with rarfile.RarFile(ficheiro) as arquivo:
            if arquivo.needs_password():
                return "RAR cifrado"
    return None


def procurar_protegidos(sistema, registos, rotulo, csv_protegidos):
    """Verifica todos os ficheiros, pelo conteúdo e não pela extensão."""
    iniciar_passo("Ficheiros protegidos")
    protegidos, falhas = [], 0
    for numero, r in enumerate(registos, 1):
        # if numero % 500 == 0:
        #     print(f"\r  Procura de ficheiros protegidos: {numero}/{len(registos)}", end="")
        if numero % 100 == 0 or numero == len(registos):
            barra_progresso("Ficheiros protegidos", numero, len(registos))
        if r["tamanho"] < 8:
            continue
        try:
            with io.BufferedReader(FicheiroDaImagem(sistema, r["inode"])) as ficheiro:
                tipo = tipo_de_proteccao(ficheiro)
        except Exception as erro:  # ficheiros truncados ou danificados são contabilizados
            registar_falha("protegidos", r["caminho"], erro)
            falhas += 1
            continue
        if tipo:
            linha = (r["caminho"], tipo, r["tamanho"], formatar_data(r["modificado"]),
                     "Eliminado" if r["eliminado"] else "Existente")
            protegidos.append(linha)
            csv_protegidos.writerow([rotulo, *linha])
    print()
    avisos = [f"{falhas} ficheiros não puderam ser verificados quanto a protecção."] if falhas else []
    seccao = ("Ficheiros protegidos por palavra-passe",
              ["Caminho", "Protecção", "Bytes", "Modificado (UTC)", "Estado"], protegidos)
    return seccao, avisos


SID_CONHECIDOS = {"S-1-5-18": "Sistema (SYSTEM)", "S-1-5-19": "Serviço local",
                  "S-1-5-20": "Serviço de rede", "S-1-5-32-544": "Grupo Administradores"}


def converter_sid(dados):
    autoridade = int.from_bytes(dados[2:8], "big")
    partes = [int.from_bytes(dados[8 + 4 * i:12 + 4 * i], "little") for i in range(dados[1])]
    return "-".join(["S", str(dados[0]), str(autoridade), *map(str, partes)])


def ler_descritores(sistema):
    """Lê $Secure:$SDS e devolve {identificador de segurança: SID do proprietário}."""
    objecto = sistema.open_meta(inode=9)
    for atributo in objecto:
        if int(atributo.info.type) == 128 and atributo.info.name == b"$SDS":
            dados, posicao = bytearray(), 0
            while posicao < atributo.info.size:
                parte = objecto.read_random(posicao, min(BLOCO, atributo.info.size - posicao),
                                            atributo.info.type, atributo.info.id)
                if not parte:
                    break
                dados += parte
                posicao += len(parte)
            break
    else:
        return {}
    proprietarios, posicao = {}, 0
    while posicao + 20 <= len(dados):
        identificador = int.from_bytes(dados[posicao + 4:posicao + 8], "little")
        registado = int.from_bytes(dados[posicao + 8:posicao + 16], "little")
        tamanho = int.from_bytes(dados[posicao + 16:posicao + 20], "little")
        if registado != posicao or not 40 <= tamanho <= 0x40000:
            posicao = (posicao // 0x40000 + 1) * 0x40000  # bloco seguinte
            continue
        descritor = bytes(dados[posicao + 20:posicao + tamanho])
        inicio = int.from_bytes(descritor[4:8], "little")
        if inicio:
            proprietarios[identificador] = converter_sid(descritor[inicio:])
        posicao += (tamanho + 15) // 16 * 16
    return proprietarios


def nomes_dos_sid(sistema, registos, pasta):
    """Associa SID a nomes através dos perfis registados no Windows."""
    nomes = dict(SID_CONHECIDOS)
    for r in registos:
        if r["caminho"].lower() == "/windows/system32/config/software" and not r["eliminado"]:
            destino = os.path.join(pasta, "software_sid")
            ler_ficheiro(sistema, r["caminho"], destino)
            chave = RegistryHive(destino).get_key(
                r"\Microsoft\Windows NT\CurrentVersion\ProfileList")
            for perfil in chave.iter_subkeys():
                caminho = perfil.get_value("ProfileImagePath")
                if caminho:
                    nomes.setdefault(perfil.name, str(caminho).split("\\")[-1])
    return nomes


def analisar_proprietarios(sistema, registos, pasta, rotulo):
    iniciar_passo("Proprietarios")
    try:
        descritores = ler_descritores(sistema)
        nomes = nomes_dos_sid(sistema, registos, pasta)
    except Exception as erro:
        registar_falha("proprietários", "volume", erro)
        return [], [f"Proprietários não obtidos: {erro}"]
    if not descritores:
        return [], ["Sem informação de proprietários (o volume não é NTFS 3.x)."]
    linhas, contagem = [], Counter()
    for numero, r in enumerate(registos):
        barra_progresso("Proprietários", numero, len(registos), r["caminho"])
        try:
            objecto = sistema.open_meta(inode=r["inode"])
            sid = "-"
            for atributo in objecto:
                if int(atributo.info.type) == 16 and atributo.info.size >= 56:
                    dados = objecto.read_random(52, 4, atributo.info.type, atributo.info.id)
                    sid = descritores.get(int.from_bytes(dados, "little"), "-")
                    break
        except (IOError, RuntimeError) as erro:
            registar_falha("proprietarios", r["caminho"], erro)
            continue
        nome = nomes.get(sid, "(desconhecido)")
        contagem[(sid, nome)] += 1
        linhas.append((rotulo, sid, nome, r["caminho"], formatar_data(r["modificado"]),
                       "Eliminado" if r["eliminado"] else "Existente"))
    fim_barra("Proprietários", len(registos))
    escrever_csv(f"proprietarios_{CARIMBO}.csv",
                 ["Volume", "SID", "Nome", "Caminho", "Modificado (UTC)", "Estado"],
                 sorted(linhas, key=lambda x: (x[1], x[3])))
    seccao = ("Ficheiros por proprietário (NTFS)", ["SID", "Nome", "Ficheiros"],
              [(s, n, q) for (s, n), q in contagem.most_common()])
    return [seccao], []


def adicionar_campo(paragrafo, instrucao):
    """Insere um campo do Word, como PAGE ou NUMPAGES."""
    campo = OxmlElement("w:fldSimple")
    campo.set(qn("w:instr"), instrucao)
    sequencia = OxmlElement("w:r")
    texto = OxmlElement("w:t")
    texto.text = "1"
    sequencia.append(texto)
    campo.append(sequencia)
    paragrafo._p.append(campo)


def adicionar_rodape(documento):
    seccao = documento.sections[0]
    largura = seccao.page_width - seccao.left_margin - seccao.right_margin
    paragrafo = seccao.footer.paragraphs[0]
    tabulacoes = paragrafo.paragraph_format.tab_stops
    # Anula as tabulações predefinidas do estilo de rodapé
    for posicao in (Inches(3.25), Inches(6.5)):
        tabulacoes.add_tab_stop(posicao, WD_TAB_ALIGNMENT.CLEAR)
    tabulacoes.add_tab_stop(largura, WD_TAB_ALIGNMENT.RIGHT)
    paragrafo.add_run("Gerado automaticamente por relatorio_forense.py\tPágina ")
    adicionar_campo(paragrafo, "PAGE")
    paragrafo.add_run(" de ")
    adicionar_campo(paragrafo, "NUMPAGES")


def recolher_metadados(sistema, registos, pasta, rotulo):
    """Recolhe metadados do sistema de ficheiros (NTFS) e internos (ExifTool)."""
    sistema_linhas, internos, suspeitos, lote, avisos = [], [], [], {}, []
    iniciar_passo("Metadados")

    def correr_exiftool():
        if not lote:
            return
        try:
            resultado = subprocess.run(["exiftool", "-j", "-G1", "-a", "-u", *lote],
                                       capture_output=True)
            for item in json.loads(resultado.stdout or b"[]"):
                caminho = lote[item["SourceFile"].replace("/", os.sep)]
                for campo, valor in item.items():
                    if campo != "SourceFile" and not campo.startswith("System:"):
                        internos.append((rotulo, caminho, campo, str(valor)))
        except (OSError, ValueError, KeyError) as erro:
            registar_falha("metadados", r["caminho"], erro)
            avisos.append(f"ExifTool: {erro}")
        for temporario in lote:
            try:
                os.remove(temporario)
            except OSError:
                pass
        lote.clear()
    for numero, r in enumerate(registos):
        if numero % 100 == 0:
            barra_progresso("Metadados", numero, len(registos))
        try:
            objecto = sistema.open_meta(inode=r["inode"])
            datas_fn, fluxos = ["-"] * 4, []
            for atributo in objecto:
                tipo, ident = int(atributo.info.type), atributo.info.id
                nome = (atributo.info.name or b"").decode("utf-8", "replace")
                if tipo == 48 and datas_fn[0] == "-":  # $FILE_NAME
                    dados = objecto.read_random(0, 40, atributo.info.type, ident)
                    datas_fn = [data_filetime(dados[i:i + 8]) for i in (8, 16, 24, 32)]
                elif tipo == 128 and nome:  # fluxo de dados alternativo (ADS)
                    conteudo = ""
                    if nome == "Zone.Identifier":
                        conteudo = objecto.read_random(
                            0, min(atributo.info.size, 1024), atributo.info.type, ident
                        ).decode("utf-8", "replace")
                        suspeitos.append((r["caminho"], "Descarregado", conteudo))
                    fluxos.append(f"{nome} {conteudo}".strip())
            criado = formatar_data(r["criado"])
            if criado != "-" and datas_fn[0] != "-" and criado < datas_fn[0]:
                suspeitos.append((r["caminho"], "Possível alteração de datas",
                                  f"$SI: {criado} | $FN: {datas_fn[0]}"))
            sistema_linhas.append((rotulo, r["caminho"], r["inode"],
                                   formatar_data(objecto.info.meta.ctime), *datas_fn,
                                   " | ".join(fluxos)))
            if (r["extensao"] in EXTENSOES_METADADOS and 0 < r["tamanho"] <= LIMITE_HASH
                    and not r["caminho"].lower().startswith(("/windows/", "/program files"))):
                temporario = os.path.join(pasta, f"meta_{numero}{r['extensao']}")
                with FicheiroDaImagem(sistema, r["inode"]) as origem, open(temporario, "wb") as destino:
                    while dados := origem.read(BLOCO):
                        destino.write(dados)
                lote[temporario] = r["caminho"]
                if len(lote) >= 50:
                    correr_exiftool()
        except (IOError, RuntimeError):
            continue
    correr_exiftool()
    barra_progresso("Metadados", len(registos), len(registos))
    print()
    escrever_csv(f"metadados_sistema_{CARIMBO}.csv",
                 ["Volume", "Caminho", "MFT", "MFT alterada", "FN criado", "FN modificado",
                  "FN MFT alterada", "FN acedido", "Fluxos alternativos"], sistema_linhas)
    escrever_csv(f"metadados_internos_{CARIMBO}.csv",
                 ["Volume", "Caminho", "Campo", "Valor"], internos)
    return [("Metadados a analisar", ["Caminho", "Indício", "Detalhe"], suspeitos)], avisos


def encurtar(texto, maximo=50):
    """Mantém o fim do caminho, que é onde está o nome do ficheiro."""
    return texto if len(texto) <= maximo else "..." + texto[-(maximo - 3):]


def escrever_linha(texto):
    """Substitui a linha anterior, sem nunca ultrapassar a largura do terminal."""
    texto = "".join(c if c.isprintable() else "?" for c in texto)  # caracteres de controlo
    maximo = shutil.get_terminal_size((100, 20)).columns - 3
    largura, saida = 0, []
    for c in texto:
        passo = 2 if unicodedata.east_asian_width(c) in "WF" else 1  # caracteres largos
        if largura + passo > maximo:
            break
        saida.append(c)
        largura += passo
    print("\r" + "".join(saida) + " " * (maximo - largura), end="", flush=True)


_barra = {"ultima": 0.0, "inicios": {}}


def barra_progresso(texto, actual, total, detalhe="", largura=30):
    """Barra com percentagem, tempo decorrido e o ficheiro em curso (máx. 4 actualizações por segundo)."""
    agora = time.monotonic()
    inicio = _barra["inicios"].setdefault(texto, agora)
    if actual < total and agora - _barra["ultima"] < 0.25:
        return
    _barra["ultima"] = agora
    fraccao = min(actual / total, 1) if total else 1
    cheio = int(largura * fraccao)
    decorrido = int(agora - inicio)
    linha = (f"  {texto}: [{'=' * cheio}{'-' * (largura - cheio)}] {fraccao * 100:5.1f}% "
             f"{decorrido // 60:02d}:{decorrido % 60:02d}  {encurtar(detalhe)}")
    # colunas = shutil.get_terminal_size((100, 20)).columns - 1
    # print("\r" + linha[:colunas].ljust(colunas), end="", flush=True)
    escrever_linha(linha)
    if actual >= total:
        _barra["inicios"].pop(texto, None)


def fim_barra(texto, total):
    barra_progresso(texto, total, total)
    print()


def contador_progresso(texto, quantidade, detalhe=""):
    """Para passos em que o total não se conhece de antemão."""
    agora = time.monotonic()
    if agora - _barra["ultima"] < 0.25:
        return
    _barra["ultima"] = agora
    colunas = shutil.get_terminal_size((100, 20)).columns - 1
    print("\r" + f"  {texto}: {quantidade}  {detalhe}"[:colunas].ljust(colunas), end="", flush=True)


def iniciar_passo(nome):
    """Anuncia no ecrã e no log um passo que não tem barra."""
    logging.info("início: %s", nome)
    escrever_linha("")
    print(f"\r  > {nome}...", flush=True)


def eliminacoes_reciclagem(sistema, registos):
    """Lê os ficheiros $I da Reciclagem: {caminho do $R: (data de eliminação, caminho original)}."""
    resultado = {}
    for r in registos:
        pasta, _, nome = r["caminho"].rpartition("/")
        if "$recycle.bin" not in pasta.lower() or not nome.upper().startswith("$I") or r["tamanho"] < 28:
            continue
        try:
            with io.BufferedReader(FicheiroDaImagem(sistema, r["inode"])) as ficheiro:
                dados = ficheiro.read(1024)
            versao = int.from_bytes(dados[0:8], "little")
            instante = int.from_bytes(dados[16:24], "little") // 10**7 - 11644473600
            if versao == 2:
                caracteres = int.from_bytes(dados[24:28], "little")
                original = dados[28:28 + caracteres * 2]
            else:
                original = dados[24:544]
            original = original.decode("utf-16-le", "replace").split("\x00")[0]
            resultado[f"{pasta}/$R{nome[2:]}".lower()] = (instante, original)
        except Exception as erro:  # um $I danificado não deve parar a análise
            registar_falha("reciclagem", r["caminho"], erro)
            continue
    return resultado


def e_fat(sistema):
    """Indica se o volume é FAT ou exFAT (datas em hora local, sem fuso horário)."""
    tipos = [getattr(pytsk3, nome) for nome in
             ("TSK_FS_TYPE_FAT12", "TSK_FS_TYPE_FAT16", "TSK_FS_TYPE_FAT32", "TSK_FS_TYPE_EXFAT")
             if hasattr(pytsk3, nome)]
    return sistema.info.ftype in tipos


def cronologia(sistema, registos, rotulo):
    fat = e_fat(sistema)
    unidade = "hora local do dispositivo" if fat else "UTC"
    reciclagem = eliminacoes_reciclagem(sistema, registos)
    linhas = []
    for r in registos:
        eliminado, original = reciclagem.get(r["caminho"].lower(), (0, ""))
        datas = [r["criado"], r["modificado"], r["alterado"], r["acedido"], eliminado]
        caminho = r["caminho"] + (f"  (original: {original})" if original else "")
        linhas.append((max(datas), *datas, caminho))
    linhas.sort(reverse=True)
    saida = []
    for l in linhas:
        criado, modificado, alterado, acedido, eliminado = (formatar_data(d) for d in l[1:6])
        if fat:
            alterado = "n/d (FAT)"
            acedido = acedido[:10] if acedido != "-" else acedido  # FAT só guarda a data
        saida.append((criado, modificado, alterado, acedido, eliminado, l[6]))
    cabecalhos = [f"Criado ({unidade})", f"Modificado ({unidade})",
                  "Alterado MFT (UTC)" if not fat else "Alterado MFT",
                  "Acedido (só data)" if fat else "Acedido (UTC)",
                  f"Eliminado ({'UTC' if not fat else 'Reciclagem, UTC'})", "Caminho"]
    escrever_csv(f"cronologia_{CARIMBO}.csv", ["Volume", *cabecalhos],
                 [(rotulo, *linha) for linha in saida])
    titulo = "Cronologia (ordenada pela data mais recente de cada ficheiro)"
    if fat:
        titulo += " - FAT: horas locais do equipamento, sem fuso horário; modificado com resolução de 2 s"
    return [(titulo, cabecalhos, saida)]


def ajustar_cabecalhos(titulos, para_csv=False):
    """Troca '(UTC)' pela unidade correcta das datas do volume em análise."""
    unidade = "UTC ou hora local se FAT" if para_csv else UNIDADE_DATAS
    return [t.replace("(UTC)", f"({unidade})") for t in titulos]


EQUIVALENTES_PE = {"application/x-dosexec", "application/vnd.microsoft.portable-executable",
                   "application/x-msdownload", "application/x-msdos-program"}

def mime_compativel(esperado, detectado):
    """Indica se o MIME detectado é aceitável para a extensão do ficheiro."""
    if not esperado or esperado == detectado or detectado in ("application/octet-stream",
                                                              "inode/x-empty", "(ilegível)", "(erro libmagic)", "-"):
        return True
    if detectado == "application/zip" and (esperado.startswith("application/vnd.")
                                           or esperado in ("application/java-archive", "application/epub+zip",
                                                           "application/x-zip-compressed")):
        return True
    if detectado in ("application/CDFV2", "application/x-ole-storage", "application/msword") \
            and (esperado.startswith("application/vnd.ms") or esperado == "application/msword"):
        return True
    if esperado.startswith("text/") and detectado.startswith("text/"):
        return True
    return esperado in EQUIVALENTES_PE and detectado in EQUIVALENTES_PE


def determinar_mime(sistema, registos, rotulo):
    """Determina o tipo MIME de cada ficheiro a partir do conteúdo."""
    iniciar_passo("Tipos MIME")
    linhas, contagem, discrepancias = [], Counter(), []
    total = len(registos)
    for numero, r in enumerate(registos, 1):
        if numero % 100 == 0 or numero == total:
            barra_progresso("Tipos MIME", numero, total)
        detectado = "-"
        if r["tamanho"] > 0:
            try:
                objecto = sistema.open_meta(inode=r["inode"])
                dados = objecto.read_random(0, min(4096, r["tamanho"]))
                try:
                    detectado = magic.from_buffer(dados, mime=True)
                except Exception:
                    try:  # volta a tentar só com o início, que costuma evitar a regra que falha
                        detectado = magic.from_buffer(dados[:512], mime=True)
                    except Exception as erro:
                        registar_falha("mime (libmagic)", r["caminho"], erro)
                        # ficheiro sem bytes nulos: provavelmente texto
                        detectado = "text/plain (estimado)" if b"\x00" not in dados[:4096] else "(erro libmagic)"
            except (IOError, RuntimeError) as erro:
                registar_falha("mime", r["caminho"], erro)
                detectado = "(ilegível)"
        esperado = mimetypes.guess_type(r["caminho"])[0] or ""
        compativel = mime_compativel(esperado, detectado)
        contagem[detectado] += 1
        linhas.append((rotulo, r["caminho"], detectado, esperado or "-", "sim" if compativel else "NÃO"))
        if not compativel:
            discrepancias.append((r["caminho"], esperado, detectado, "Eliminado" if r["eliminado"] else "Existente"))
    print()
    escrever_csv(f"mime_{CARIMBO}.csv",
                 ["Volume", "Caminho", "MIME detectado", "MIME esperado pela extensão", "Compatível"], linhas)
    return [("Tipos MIME mais frequentes", ["MIME", "Quantidade"], contagem.most_common(20)),
            ("MIME não corresponde à extensão",
             ["Caminho", "Esperado pela extensão", "Detectado", "Estado"], discrepancias)], []


PACOTES = ["libewf-python", "pytsk3", "python-docx", "regipy", "evtx",
           "msoffcrypto-tool", "pypdf", "py7zr", "rarfile", "python-magic-bin", "striprtf", "extract-msg"]


def versao_pacote(nome):
    try:
        return metadata.version(nome)
    except metadata.PackageNotFoundError:
        return "não instalado"


def versao_exiftool():
    try:
        return subprocess.run(["exiftool", "-ver"], capture_output=True, text=True).stdout.strip() or "?"
    except OSError:
        return "não encontrado"


def ambiente_de_analise():
    """Tudo o que é preciso para repetir a análise nas mesmas condições."""
    with open(SCRIPT, "rb") as ficheiro:
        hash_script = hashlib.sha256(ficheiro.read()).hexdigest()
    linhas = [("Relatório Forense - ", COPYRIGHT),
              ("Versão da aplicação", VERSAO),
              ("Comando executado", " ".join(sys.argv)),
              ("SHA-256 do relatorio_forense.py", hash_script),
              ("Python", platform.python_version()),
              ("Sistema operativo", platform.platform()),
              ("ExifTool", versao_exiftool())]
    return linhas + [(nome, versao_pacote(nome)) for nome in PACOTES]


RE_URL = re.compile(rb"(?:https?|ftp)://[^\s\"'<>\\^`{|}\x00-\x1f\x7f-\xff]{4,300}", re.I)
RE_EMAIL = re.compile(rb"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@"
                      rb"(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![A-Za-z0-9\-])")
LIMITE_PESQUISA = 50 * 1024 * 1024  # ficheiros maiores não são pesquisados
# Pastas do sistema, onde há milhares de URLs sem interesse
IGNORAR_CAMINHOS = ("/windows/", "/program files", "/programdata/microsoft")
# Endereços de esquemas XML e outros, presentes em quase todos os documentos
IGNORAR_URLS = ("http://schemas.", "https://schemas.", "http://www.w3.org/", "https://www.w3.org/",
                "http://purl.org/", "http://ns.adobe.com/", "http://www.openxmlformats.org/")
FALSOS_EMAILS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "dll", "exe"}


def texto_do_pdf(dados, caminho):
    """Extrai o texto, os endereços das ligações (/URI) e os metadados de um PDF."""
    partes = []
    try:
        leitor = PdfReader(io.BytesIO(dados))
        if leitor.is_encrypted and not leitor.decrypt(""):
            registar_falha("urls e emails (pdf cifrado)", caminho, ValueError("exige palavra-passe"))
            return partes
        if leitor.metadata:
            partes.append(" ".join(str(v) for v in leitor.metadata.values()).encode("utf-8", "ignore"))
        for pagina in leitor.pages[:1000]:
            try:
                texto = pagina.extract_text() or ""
                # junta endereços partidos por quebras de linha, à volta de "@" e "://"
                texto = re.sub(r"\s*@\s*", "@", re.sub(r"(://)\s+", r"\1", texto))
                partes.append(texto.encode("utf-8", "ignore"))
                anotacoes = pagina.get("/Annots")
                for anotacao in (anotacoes.get_object() if anotacoes else []):
                    accao = anotacao.get_object().get("/A")
                    uri = accao.get_object().get("/URI") if accao is not None else None
                    if uri:
                        partes.append(str(uri).encode("utf-8", "ignore"))
            except Exception as erro:  # uma página danificada não impede as restantes
                registar_falha("urls e emails (pdf, pagina)", caminho, erro)
    except Exception as erro:
        registar_falha("urls e emails (pdf)", caminho, erro)
        return []  # sem texto extraído, a pesquisa recorre aos bytes em bruto
    return partes


LIMITE_DESCOMPRIMIDO = 200 * 1024 * 1024  # total descomprimido por ficheiro
PROFUNDIDADE_MAXIMA = 3                   # níveis de arquivos dentro de arquivos
MAX_ELEMENTOS = 500                       # elementos analisados por arquivo


def ler_limitado(leitor, orcamento, caminho):
    """Lê um fluxo descomprimido sem ultrapassar o orçamento (protege contra bombas de descompressão)."""
    dados = leitor.read(max(orcamento[0], 0))
    if leitor.read(1):
        registar_falha("urls e emails (limite)", caminho, ValueError("conteudo truncado"))
    orcamento[0] -= len(dados)
    return dados


def extrair_partes(dados, caminho, orcamento):
    """Gera (nome, conteúdo) para cada parte contida num arquivo, mensagem ou RTF."""
    minusculas = caminho.lower()
    if dados.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(io.BytesIO(dados)) as arquivo:
            for item in arquivo.infolist()[:MAX_ELEMENTOS]:
                if item.is_dir() or item.flag_bits & 1:  # ignora pastas e entradas cifradas
                    continue
                with arquivo.open(item) as fluxo:
                    yield item.filename, ler_limitado(fluxo, orcamento, caminho)
    elif dados.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(dados)) as fluxo:
            yield "gz", ler_limitado(fluxo, orcamento, caminho)
    elif dados.startswith(b"BZh"):
        with bz2.BZ2File(io.BytesIO(dados)) as fluxo:
            yield "bz2", ler_limitado(fluxo, orcamento, caminho)
    elif dados.startswith(b"\xfd7zXZ\x00"):
        with lzma.LZMAFile(io.BytesIO(dados)) as fluxo:
            yield "xz", ler_limitado(fluxo, orcamento, caminho)
    elif dados[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(dados)) as arquivo:
            for membro in arquivo.getmembers()[:MAX_ELEMENTOS]:
                if membro.isfile():
                    with arquivo.extractfile(membro) as fluxo:
                        yield membro.name, ler_limitado(fluxo, orcamento, caminho)
    elif dados.startswith(b"7z\xbc\xaf\x27\x1c"):
        with py7zr.SevenZipFile(io.BytesIO(dados)) as arquivo:
            if arquivo.needs_password():
                raise ValueError("7z cifrado")
            for item in [i for i in arquivo.list() if not i.is_directory][:MAX_ELEMENTOS]:
                if item.uncompressed > orcamento[0]:
                    registar_falha("urls e emails (limite)", f"{caminho}>{item.filename}",
                                   ValueError("elemento demasiado grande"))
                    continue
                resultado = arquivo.read([item.filename])
                arquivo.reset()  # obrigatório antes de nova leitura
                fluxo = resultado.get(item.filename)
                if fluxo:
                    conteudo = fluxo.read()
                    orcamento[0] -= len(conteudo)
                    yield item.filename, conteudo
    elif dados.lstrip().startswith(b"{\\rtf"):
        yield "rtf", rtf_to_text(dados.decode("latin-1")).encode("utf-8", "ignore")
    elif minusculas.endswith(".eml"):
        mensagem = message_from_bytes(dados, policy=politica_email)
        cabecalhos = []
        for campo, valor in mensagem.items():
            try:
                cabecalhos.append(f"{campo}: {valor}")
            except Exception:  # cabeçalho mal formado: os restantes continuam
                continue
        yield "cabecalhos", "\n".join(cabecalhos).encode("utf-8", "ignore")
        for parte in mensagem.walk():
            if parte.is_multipart():
                continue
            if parte.get_content_maintype() == "text":
                try:
                    yield "texto", parte.get_content().encode("utf-8", "ignore")
                except (LookupError, ValueError):  # codificação desconhecida
                    yield "texto", parte.get_payload(decode=True) or b""
            else:  # anexo: volta a ser analisado pela função recursiva
                yield parte.get_filename() or "anexo", parte.get_payload(decode=True) or b""
    elif minusculas.endswith(".msg") and dados.startswith(b"\xd0\xcf\x11\xe0"):
        mensagem = extract_msg.openMsg(io.BytesIO(dados))
        try:
            campos = ("sender", "to", "cc", "bcc", "subject", "body")
            yield "texto", "\n".join(str(getattr(mensagem, c, "") or "") for c in campos).encode("utf-8", "ignore")
            html = getattr(mensagem, "htmlBody", None)
            if isinstance(html, bytes):
                yield "html", html
            for anexo in mensagem.attachments:
                if isinstance(getattr(anexo, "data", None), bytes):
                    yield getattr(anexo, "longFilename", None) or "anexo", anexo.data
        finally:
            mensagem.close()


def conteudos_a_pesquisar(dados, caminho, profundidade=0, orcamento=None):
    """Devolve o texto a pesquisar: o conteúdo e, em arquivos, e-mails e PDF, o de cada parte."""
    if orcamento is None:
        orcamento = [LIMITE_DESCOMPRIMIDO]
    if dados.startswith(b"%PDF"):
        partes = texto_do_pdf(dados, caminho)
        if partes:
            yield from partes
            return
    yield dados
    if profundidade >= PROFUNDIDADE_MAXIMA:
        return
    try:
        for nome, conteudo in extrair_partes(dados, caminho, orcamento):
            yield from conteudos_a_pesquisar(conteudo, f"{caminho}>{nome}", profundidade + 1, orcamento)
    except Exception as erro:
        registar_falha("urls e emails (arquivo)", caminho, erro)


BLOCO_PESQUISA = 8 * 1024 * 1024
SOBREPOSICAO = 1024                    # bytes repetidos entre blocos, para não partir endereços
LIMITE_FICHEIRO_GRANDE = 16 * 1024 ** 3  # máximo lido por ficheiro grande


def achados_em_bytes(dados, minimo=0, final=True):
    """Gera (tipo, valor, posição). Ignora o que termina antes de 'minimo' (já visto no bloco
    anterior) e, se o bloco não for o último, o que termina no seu fim (será visto no seguinte)."""
    variantes = [(dados, 1)]
    if dados.count(b"\x00") > len(dados) // 4:  # provável UTF-16
        variantes += [(dados[0::2], 2), (dados[1::2], 2)]
    for bloco, passo in variantes:
        for achado in RE_URL.finditer(bloco):
            if achado.end() * passo < minimo or (not final and achado.end() == len(bloco)):
                continue
            url = achado.group().decode("ascii", "ignore").rstrip(".,;:)]'\"")
            if not url.lower().startswith(IGNORAR_URLS):
                yield "URL", url, achado.start() * passo
        for achado in RE_EMAIL.finditer(bloco):
            if achado.end() * passo < minimo or (not final and achado.end() == len(bloco)):
                continue
            email = achado.group().decode("ascii", "ignore").lower()
            if email.rsplit(".", 1)[-1] not in FALSOS_EMAILS:
                yield "E-mail", email, achado.start() * passo


def procurar_em_bytes(dados, minimo=0, final=True):
    urls, emails = [], []
    for tipo, valor, _ in achados_em_bytes(dados, minimo, final):
        (urls if tipo == "URL" else emails).append(valor)
    return urls, emails


def pesquisar_em_blocos(sistema, r):
    """Pesquisa um ficheiro grande por blocos, sem o carregar todo para memória."""
    objecto = sistema.open_meta(inode=r["inode"])
    limite = min(r["tamanho"], LIMITE_FICHEIRO_GRANDE)
    if r["tamanho"] > limite:
        registar_falha("urls e emails (limite)", r["caminho"],
                       ValueError(f"so' os primeiros {limite} bytes foram pesquisados"))
    urls, emails, cauda, posicao = [], [], b"", 0
    while posicao < limite:
        dados = objecto.read_random(posicao, min(BLOCO_PESQUISA, limite - posicao))
        if not dados:
            break
        bloco = cauda + dados
        posicao += len(dados)
        barra_progresso("Ficheiro grande", posicao, limite, os.path.basename(r["caminho"]))
        u, e = procurar_em_bytes(bloco, len(cauda), posicao >= limite)
        urls += u
        emails += e
        cauda = bloco[-SOBREPOSICAO:]
    return urls, emails


def procurar_urls_emails(sistema, registos, rotulo, conhecidos=None):
    """Procura URLs e endereços de e-mail no conteúdo dos ficheiros."""
    conhecidos = conhecidos if conhecidos is not None else {"URL": set(), "E-mail": set()}
    encontrados = {"URL": Counter(), "E-mail": Counter()}  # (valor, caminho, estado) -> ocorrências
    total = len(registos)
    for numero, r in enumerate(registos, 1):
        if numero % 100 == 0 or numero == total:
            barra_progresso("URLs e e-mails", numero, total)
        caminho = r["caminho"]
        if r["tamanho"] <= 0 or caminho.lower().startswith(IGNORAR_CAMINHOS):
            continue
        estado = "Eliminado" if r["eliminado"] else "Existente"
        try:
            if r["tamanho"] > LIMITE_PESQUISA:
                partes = [pesquisar_em_blocos(sistema, r)]
            else:
                with io.BufferedReader(FicheiroDaImagem(sistema, r["inode"])) as ficheiro:
                    dados = ficheiro.read()
                partes = (procurar_em_bytes(c) for c in conteudos_a_pesquisar(dados, caminho))
            for urls, emails in partes:
                for valor in urls:
                    encontrados["URL"][(valor, caminho, estado)] += 1
                    conhecidos["URL"].add(valor)
                for valor in emails:
                    encontrados["E-mail"][(valor, caminho, estado)] += 1
                    conhecidos["E-mail"].add(valor)
        except (IOError, RuntimeError) as erro:
            registar_falha("urls e emails", caminho, erro)
    print()
    logging.info("[urls e emails] %s: %d URL distintos, %d e-mails distintos", rotulo,
                 len({k[0] for k in encontrados["URL"]}), len({k[0] for k in encontrados["E-mail"]}))

    escrever_csv(f"urls_emails_{CARIMBO}.csv",
                 ["Volume", "Tipo", "Valor", "Caminho", "Estado", "Ocorrências"],
                 [(rotulo, tipo, valor, caminho, estado, n)
                  for tipo, contagem in encontrados.items()
                  for (valor, caminho, estado), n in sorted(contagem.items())])

    seccoes = []
    for tipo, titulo in (("URL", "Endereços URL encontrados"),
                         ("E-mail", "Endereços de e-mail encontrados")):
        resumo = {}
        for (valor, caminho, estado), n in encontrados[tipo].items():
            item = resumo.setdefault(valor, [0, set(), caminho])
            item[0] += n
            item[1].add(caminho)
        linhas = sorted(((valor, i[0], len(i[1]), i[2]) for valor, i in resumo.items()),
                        key=lambda x: (-x[1], x[0]))
        seccoes.append((titulo, [tipo, "Ocorrências", "N.º de ficheiros", "Primeiro ficheiro"], linhas))
    return seccoes


def pesquisar_em_bruto(imagem, sistema, deslocamento, rotulo, conhecidos):
    """Pesquisa todo o volume e mostra só o que não existe em ficheiros."""
    total = sistema.info.block_count * sistema.info.block_size
    novos, cauda, posicao = {}, b"", 0  # (tipo, valor) -> [ocorrências, primeira posição]
    while posicao < total:
        barra_progresso("Pesquisa no volume", posicao, total)
        try:
            dados = imagem.read(deslocamento + posicao, min(BLOCO_PESQUISA, total - posicao))
        except (IOError, RuntimeError) as erro:
            registar_falha("pesquisa no volume", f"{rotulo} @ {deslocamento + posicao}", erro)
            break
        if not dados:
            break
        bloco, inicio = cauda + dados, posicao - len(cauda)
        posicao += len(dados)
        for tipo, valor, pos in achados_em_bytes(bloco, len(cauda), posicao >= total):
            if valor not in conhecidos[tipo]:
                item = novos.setdefault((tipo, valor), [0, deslocamento + inicio + pos])
                item[0] += 1
        cauda = bloco[-SOBREPOSICAO:]
    barra_progresso("Pesquisa no volume", total, total)
    print()
    escrever_csv(f"urls_emails_bruto_{CARIMBO}.csv",
                 ["Volume", "Tipo", "Valor", "Ocorrências", "Primeira posição (bytes na imagem)"],
                 [(rotulo, t, v, n, p) for (t, v), (n, p) in sorted(novos.items())])
    seccoes = []
    for tipo, titulo in (("URL", "URLs fora de ficheiros (espaço não alocado, slack, sobrescritos)"),
                         ("E-mail", "E-mails fora de ficheiros (espaço não alocado, slack, sobrescritos)")):
        linhas = sorted(((v, n, p) for (t, v), (n, p) in novos.items() if t == tipo),
                        key=lambda x: (-x[1], x[0]))
        seccoes.append((titulo, [tipo, "Ocorrências", "Primeira posição (bytes)"], linhas))
    return seccoes


def formatar_duracao(segundos):
    horas, resto = divmod(int(segundos), 3600)
    minutos, segundos = divmod(resto, 60)
    return f"{horas:02d}:{minutos:02d}:{segundos:02d}"


@contextmanager
def capturar_stderr(passo):
    """Desvia para o log as mensagens que as bibliotecas em C escrevem no ecrã."""
    sys.stderr.flush()
    copia = os.dup(2)
    with tempfile.TemporaryFile() as temporario:
        os.dup2(temporario.fileno(), 2)
        try:
            yield
        finally:
            sys.stderr.flush()
            os.dup2(copia, 2)
            os.close(copia)
            temporario.seek(0)
            linhas = temporario.read().decode("utf-8", "replace").strip().splitlines()
            if linhas:
                logging.warning("[%s] %d linhas escritas pela biblioteca: %s",
                                passo, len(linhas), " | ".join(linhas[:20]))


DESCRICOES = {
    "inventario": "Lista completa de ficheiros: caminho, tamanho, datas, estado (existente ou eliminado) e SHA-256 quando calculado.",
    "cronologia": "Todas as datas de cada ficheiro (criado, modificado, alterado MFT, acedido, eliminado), da mais recente para a mais antiga.",
    "eventos": "Eventos relevantes dos registos do Windows (inícios de sessão, serviços instalados, registos apagados, etc.).",
    "utilizadores": "Ficheiros alterados em cada perfil de utilizador.",
    "protegidos": "Ficheiros protegidos por palavra-passe (ZIP, 7z, RAR, Office, PDF).",
    "mime": "Tipo MIME de cada ficheiro, detectado pelo conteúdo, e comparação com o esperado pela extensão.",
    "metadados_sistema": "Metadados do sistema de ficheiros NTFS: datas $FILE_NAME, entrada MFT e fluxos de dados alternativos.",
    "metadados_internos": "Metadados internos dos ficheiros (autor, máquina fotográfica, GPS, etc.), extraídos com o ExifTool.",
    "proprietarios": "Proprietário (SID) de cada ficheiro em volumes NTFS.",
    "urls_emails": "URLs e endereços de e-mail encontrados no conteúdo dos ficheiros.",
    "urls_emails_bruto": "URLs e e-mails encontrados fora de ficheiros (espaço não alocado, slack, sobrescritos).",
    "carving": "Ficheiros recuperados pelo PhotoRec, com tamanho e SHA-256.",
    "eliminados_extraidos": "Ficheiros eliminados extraídos: caminho original, ficheiro gravado, tamanho e SHA-256.",
}


def descricao_csv(nome, carimbo):
    return DESCRICOES.get(nome[:-len(f"_{carimbo}.csv")], "Dados da análise (CSV).")


def gerar_indice(carimbo, nome_relatorio, nome_log, imagem, caso, examinador):
    """Cria um índice HTML com a descrição e a ligação de cada ficheiro gerado."""
    entradas = [(nome_relatorio, "Relatório forense preliminar, editável (Word)."),
                (nome_log, "Registo da análise: ambiente, avisos e falhas.")]
    entradas += [(f, descricao_csv(f, carimbo)) for f in sorted(glob.glob(f"*_{carimbo}.csv"))]
    if os.path.isdir(f"carving_{carimbo}"):
        entradas.append((f"carving_{carimbo}", "Pasta com os ficheiros recuperados pelo PhotoRec."))
    if os.path.isdir(f"eliminados_{carimbo}"):
        entradas.append((f"eliminados_{carimbo}", "Pasta com o conteúdo dos ficheiros eliminados extraídos."))
    for algoritmo in ("sha256", "sha512"):  # retire o que não utilizar
        entradas.append((f"hashes_{carimbo}.{algoritmo}",
                         f"Manifesto com os {algoritmo.upper()} do relatório, do log, do índice e dos CSV."))
    linhas = "\n".join(
        f'<tr><td><a href="{urllib.parse.quote(nome)}">{html.escape(nome)}</a></td>'
        f'<td>{html.escape(descricao)}</td></tr>' for nome, descricao in entradas)
    agora = datetime.now().astimezone()
    pagina = """<!DOCTYPE html>
<html lang="pt-PT"><head><meta charset="utf-8">
<title>Ficheiros do relatório forense</title>
<style>
:root { color-scheme: light dark; }
body { font-family: Segoe UI, Arial, sans-serif; margin: 2rem auto; max-width: 60rem; padding: 0 1rem; }
table { border-collapse: collapse; width: 100%; }
td, th { border: 1px solid #8886; padding: .5rem .7rem; text-align: left; vertical-align: top; }
th { background: #8882; }
</style></head><body>
<h1>Ficheiros do relatório forense</h1>
<p><b>Caso:</b> @@CASO@@<br><b>Examinador:</b> @@EXAMINADOR@@<br><b>Imagem:</b> @@IMAGEM@@<br>
<b>Gerado em:</b> @@DATA@@</p>
<table><tr><th>Ficheiro</th><th>Descrição</th></tr>
@@LINHAS@@
</table>
<p>As ligações são relativas: mantenha todos os ficheiros na mesma pasta. Abra cópias dos CSV
em modo de leitura, porque gravar um ficheiro altera o seu hash.</p>
</body></html>"""
    for marca, valor in (("@@CASO@@", caso or "(a preencher)"), ("@@EXAMINADOR@@", examinador or "(a preencher)"),
                         ("@@IMAGEM@@", os.path.abspath(imagem)), ("@@DATA@@", f"{agora:%Y-%m-%d %H:%M:%S} (UTC{agora:%z})")):
        pagina = pagina.replace(marca, html.escape(valor))
    pagina = pagina.replace("@@LINHAS@@", linhas)
    with open(f"indice_{carimbo}.html", "w", encoding="utf-8") as saida:
        saida.write(pagina)
    print(f"Índice dos ficheiros: indice_{carimbo}.html")


def verificar_ferramentas(carving):
    """Avisa logo no início se falta algum programa externo."""
    em_falta = []
    if not shutil.which("exiftool"):
        em_falta.append("ExifTool (metadados internos dos ficheiros)")
    if carving and not (shutil.which("photorec_win") or shutil.which("photorec")):
        em_falta.append("PhotoRec (opção --carving)")
    for programa in em_falta:
        print(f"AVISO: {programa} não encontrado; essa parte não será executada.")
        logging.warning("Programa externo não encontrado: %s", programa)


def hash_dos_segmentos(segmentos):
    """SHA-256 de cada ficheiro da imagem (E01, E02, ...), com barra de progresso."""
    linhas = []
    for caminho in segmentos:
        total = os.path.getsize(caminho)
        resumo, lidos = hashlib.sha256(), 0
        with open(caminho, "rb") as ficheiro:
            while dados := ficheiro.read(BLOCO):
                resumo.update(dados)
                lidos += len(dados)
                barra_progresso("Hash do ficheiro E01", lidos, total, os.path.basename(caminho))
        fim_barra("Hash do ficheiro E01", total)
        logging.info("SHA-256 de %s: %s", caminho, resumo.hexdigest())
        linhas.append((os.path.basename(caminho), total, resumo.hexdigest()))
    return linhas


ALGORITMOS_POR_TAMANHO = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}


def procurar_ficheiro_de_hashes(nome):
    """Procura o .txt com o mesmo nome da imagem, na mesma pasta."""
    pasta, ficheiro = os.path.split(nome)
    alvos = {os.path.splitext(ficheiro)[0].lower() + ".txt", ficheiro.lower() + ".txt"}
    for item in os.listdir(pasta or "."):
        if item.lower() in alvos:
            return os.path.join(pasta, item)
    return None


def ler_hashes_do_ficheiro(caminho):
    """Extrai os hashes (MD5, SHA-1, SHA-256, SHA-512) de um ficheiro de texto."""
    with open(caminho, "rb") as ficheiro:
        bruto = ficheiro.read(1024 * 1024)
    codificacao = "utf-16" if bruto[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    texto = bruto.decode(codificacao, "replace")
    encontrados = {}
    for achado in re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,128}(?![0-9A-Fa-f])", texto):
        algoritmo = ALGORITMOS_POR_TAMANHO.get(len(achado))
        if algoritmo:
            encontrados.setdefault(achado.lower(), algoritmo)
    return encontrados


def validar_com_ficheiro_de_hashes(documento, nome, hashes, hashes_segmentos, completo):
    """Compara os hashes calculados com os do .txt que acompanha a imagem."""
    documento.add_heading("Validação com o ficheiro de hashes da imagem", level=2)
    caminho = procurar_ficheiro_de_hashes(nome)
    if not caminho:
        documento.add_paragraph("Não foi encontrado um ficheiro .txt com o mesmo nome da imagem.")
        logging.info("Ficheiro de hashes da imagem: não encontrado")
        return
    with open(caminho, "rb") as ficheiro:
        hash_do_txt = hashlib.sha256(ficheiro.read()).hexdigest()
    conhecidos = ler_hashes_do_ficheiro(caminho)
    calculados = {"MD5": {}, "SHA1": {}, "SHA256": {}}
    for algoritmo, valor, _, _ in hashes:
        calculados[algoritmo][valor.lower()] = "conteúdo da imagem"
    for ficheiro, _, valor in hashes_segmentos:
        calculados["SHA256"].setdefault(valor.lower(), f"ficheiro {ficheiro}")
    linhas, resultado = [], {}
    for valor, algoritmo in conhecidos.items():
        if algoritmo not in calculados:
            linhas.append((algoritmo, valor, "Não verificável (não calculado)"))
            continue
        origem = calculados[algoritmo].get(valor)
        linhas.append((algoritmo, valor, f"CONFERE: {origem}" if origem else "Não coincide"))
        resultado[algoritmo] = resultado.get(algoritmo, False) or bool(origem)
    documento.add_paragraph(f"Ficheiro: {os.path.basename(caminho)} (SHA-256: {hash_do_txt})")
    tabela(documento, ["Algoritmo", "Hash no ficheiro", "Resultado"], linhas)
    falharam = [a for a, ok in resultado.items() if not ok]
    if not completo:
        veredicto = "A leitura da imagem ficou incompleta: esta validação não é fiável."
    elif falharam:
        veredicto = (f"ATENÇÃO: nenhum hash {', '.join(falharam)} do ficheiro coincide com o calculado. "
                     "A imagem pode ter sido alterada ou o ficheiro de hashes referir-se a outra imagem.")
    elif resultado:
        veredicto = "Os hashes do ficheiro coincidem com os calculados: a imagem corresponde ao ficheiro de hashes."
    else:
        veredicto = "O ficheiro não contém hashes MD5, SHA-1 ou SHA-256 reconhecíveis."
    documento.add_paragraph(veredicto)
    logging.info("Ficheiro de hashes %s: %s", caminho, veredicto)


RESERVA_BASE = 512 * 1024 ** 2         # relatório, CSV, log e índice
RESERVA_TEMPORARIOS = 2 * 1024 ** 3    # colmeias, ExifTool, etc.
RESERVA_LIVRE = 512 * 1024 ** 2        # espaço mantido livre durante a extracção


def formatar_tamanho(valor):
    valor = float(valor)
    for unidade in ("B", "KiB", "MiB", "GiB", "TiB"):
        if valor < 1024 or unidade == "TiB":
            return f"{valor:.0f} B" if unidade == "B" else f"{valor:.1f} {unidade}"
        valor /= 1024


def unidade_de(caminho):
    caminho = os.path.abspath(caminho)
    return os.path.splitdrive(caminho)[0].lower() or os.stat(caminho).st_dev


def verificar_espaco(tamanho_imagem, carving, extrair):
    """Confirma que há espaço no disco de destino e no dos ficheiros temporários."""
    destino, temporarios = os.getcwd(), tempfile.gettempdir()
    pedidos = [("Relatório, CSV, log e índice", destino, RESERVA_BASE),
               ("Ficheiros temporários", temporarios, RESERVA_TEMPORARIOS)]
    if carving:
        pedidos.append(("Carving (cópia em bruto e ficheiros recuperados)", destino, 2 * tamanho_imagem))
    por_unidade = {}
    for descricao, pasta, bytes_ in pedidos:
        item = por_unidade.setdefault(unidade_de(pasta), {"pasta": pasta, "total": 0, "itens": []})
        item["total"] += bytes_
        item["itens"].append(f"{descricao}: {formatar_tamanho(bytes_)}")
    suficiente = True
    for item in por_unidade.values():
        livre = shutil.disk_usage(item["pasta"]).free
        print(f"  Espaço em {item['pasta']}: livre {formatar_tamanho(livre)}, "
              f"necessário (estimativa) {formatar_tamanho(item['total'])}")
        for linha in item["itens"]:
            print(f"     - {linha}")
        logging.info("Espaço em %s: livre %s, necessário %s (%s)", item["pasta"],
                     formatar_tamanho(livre), formatar_tamanho(item["total"]), "; ".join(item["itens"]))
        if livre < item["total"]:
            suficiente = False
            print("  AVISO: espaço insuficiente neste disco.")
    if extrair:
        print("  Nota: o espaço para --extrair-eliminados será verificado depois do inventário.")
    return suficiente


NOMES_RESERVADOS = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                    *(f"LPT{i}" for i in range(1, 10))}


def nome_seguro(parte):
    """Torna um nome do volume analisado válido e inofensivo no disco de destino."""
    parte = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", parte).rstrip(" .")
    if parte in ("", ".", "..") or parte.split(".")[0].upper() in NOMES_RESERVADOS:
        parte = "_" + parte
    if len(parte) > 100:
        base, extensao = os.path.splitext(parte)
        parte = base[:100 - len(extensao)] + extensao
    return parte


def caminho_seguro(base, caminho_original, inode, usados):
    partes = [nome_seguro(p) for p in caminho_original.split("/") if p]
    destino = os.path.join(base, *partes)
    if len(os.path.abspath(destino)) > 240:  # limite do Windows sem prefixo longo
        destino = os.path.join(base, f"inode_{inode}{os.path.splitext(partes[-1])[1][:10]}")
    if destino.lower() in usados:
        raiz, extensao = os.path.splitext(destino)
        destino = f"{raiz}__{inode}{extensao}"
    usados.add(destino.lower())
    return destino


def extrair_eliminados(sistema, registos, rotulo):
    """Grava o conteúdo dos ficheiros eliminados, mantendo o caminho original."""
    iniciar_passo("Extracção de ficheiros eliminados")
    base = os.path.join(f"eliminados_{CARIMBO}", nome_seguro(rotulo)[:40])
    candidatos = sorted((r for r in registos if r["eliminado"] and r["tamanho"] > 0),
                        key=lambda r: r["modificado"], reverse=True)
    necessario = sum(r["tamanho"] for r in candidatos)
    orcamento = max(shutil.disk_usage(".").free - RESERVA_LIVRE - OPCOES.get("reservar_carving", 0), 0)
    if necessario > orcamento:
        aviso = (f"Espaço insuficiente para extrair tudo: necessário {formatar_tamanho(necessario)}, "
                 f"disponível {formatar_tamanho(orcamento)}. Serão extraídos primeiro os mais recentes.")
        print(f"\n  AVISO: {aviso}")
        logging.warning("[extracção de eliminados] %s", aviso)
    usados, linhas, ocupado = set(), [], 0
    for numero, r in enumerate(candidatos):
        barra_progresso("Eliminados extraídos", numero, len(candidatos), r["caminho"])
        destino = caminho_seguro(base, r["caminho"], r["inode"], usados)
        sha, observacao, gravado = "-", "", False
        if r["tamanho"] > LIMITE_FICHEIRO_GRANDE:
            observacao = "Não extraído: ficheiro demasiado grande"
        elif ocupado + r["tamanho"] > orcamento:
            observacao = "Não extraído: espaço em disco insuficiente"
        else:
            try:
                os.makedirs(os.path.dirname(destino), exist_ok=True)
                objecto = sistema.open_meta(inode=r["inode"])
                resumo, posicao, cabecalho = hashlib.sha256(), 0, b""
                with open(destino, "wb") as saida:
                    while posicao < r["tamanho"]:
                        dados = objecto.read_random(posicao, min(BLOCO, r["tamanho"] - posicao))
                        if not dados:
                            break
                        if posicao == 0:
                            cabecalho = dados[:8]
                        saida.write(dados)
                        resumo.update(dados)
                        posicao += len(dados)
                ocupado += posicao
                sha, gravado = resumo.hexdigest(), True
                esperado = ASSINATURAS.get(r["extensao"])
                if posicao < r["tamanho"]:
                    observacao = f"Leitura incompleta: {posicao} de {r['tamanho']} bytes"
                elif esperado and cabecalho and not cabecalho.startswith(esperado):
                    observacao = "O conteúdo pode pertencer a outro ficheiro (assinatura não corresponde)"
            except (IOError, RuntimeError, OSError) as erro:
                registar_falha("extracção de eliminados", r["caminho"], erro)
                observacao = f"Falha: {erro}"
        linhas.append([rotulo, r["caminho"], destino, r["tamanho"], sha,
                       formatar_data(r["modificado"]), observacao, gravado])
    fim_barra("Eliminados extraídos", len(candidatos))
    for linha in linhas:  # confirma que nada foi removido entretanto (antivírus)
        if linha[7] and not os.path.exists(linha[2]):
            linha[6] = "Removido depois de gravado (antivírus?)"
            registar_falha("extracção de eliminados (removido)", linha[1], FileNotFoundError(linha[2]))
    escrever_csv(f"eliminados_extraidos_{CARIMBO}.csv",
                 ["Volume", "Caminho original", "Ficheiro extraído", "Bytes", "SHA-256",
                  "Modificado (UTC)", "Observação"], [l[:7] for l in linhas])
    extraidos = sum(1 for l in linhas if l[7])
    return [(f"Ficheiros eliminados extraídos ({extraidos} de {len(candidatos)})",
             ["Caminho original", "Bytes", "SHA-256", "Observação"],
             [(l[1], l[3], l[4], l[6]) for l in linhas])]


def escrever_csv(nome, cabecalho, linhas):
    cabecalho = ajustar_cabecalhos(cabecalho, True)
    novo = not os.path.exists(nome)
    with open(nome, "a", newline="", encoding="utf-8-sig", errors="replace") as saida:
        escritor = csv.writer(saida, delimiter=";")
        if novo:
            escritor.writerow(cabecalho)
        escritor.writerows(linhas)


def executar_carving(documento, imagem):
    """Recupera ficheiros com o PhotoRec e regista o resultado."""
    documento.add_heading("Recuperação de ficheiros (carving)", level=1)
    programa = shutil.which("photorec_win") or shutil.which("photorec")
    if not programa:
        documento.add_paragraph("PhotoRec não encontrado: carving não efectuado.")
        return
    pasta = os.path.abspath(f"carving_{CARIMBO}")
    os.makedirs(pasta)
    #--------------------------------------------------------------------------------------------
    # resultado = subprocess.run(
    #     [programa, "/log", "/d", os.path.join(pasta, "recup"),
    #      "/cmd", os.path.abspath(imagem), "partition_none,wholespace,search"], cwd=pasta)
    #--------------------------------------------------------------------------------------------
    # Converte a E01 para formato em bruto, apenas durante o carving
    manipulador = pyewf.handle()
    manipulador.open(pyewf.glob(imagem))
    total = manipulador.get_media_size()
    if shutil.disk_usage(pasta).free < 2 * total:
        documento.add_paragraph("Espaço em disco insuficiente: carving não efectuado.")
        manipulador.close()
        return
    bruto = os.path.join(pasta, "imagem.dd")
    with open(bruto, "wb") as saida:
        restante = total
        while restante and (dados := manipulador.read(min(BLOCO, restante))):
            saida.write(dados)
            restante -= len(dados)
            barra_progresso("Conversão para carving", total - restante, total)
    manipulador.close()
    print()
    try:
        resultado = subprocess.run(
            [programa, "/log", "/d", "recup", "/cmd", "imagem.dd",
             "partition_none,wholespace,search"], cwd=pasta)
    finally:
        os.remove(bruto)
    linhas = []
    for raiz, _, ficheiros in os.walk(pasta):
        if not os.path.basename(raiz).startswith("recup."):
            continue
        for nome in ficheiros:
            caminho = os.path.join(raiz, nome)
            try:
                resumo = hashlib.sha256()
                with open(caminho, "rb") as entrada:
                    while dados := entrada.read(BLOCO):
                        resumo.update(dados)
                linhas.append((os.path.relpath(caminho, pasta), os.path.splitext(nome)[1].lower(),
                               os.path.getsize(caminho), resumo.hexdigest()))
            except OSError as erro:  # por exemplo, bloqueado pelo antivírus
                registar_falha("carving", caminho, erro)
                linhas.append((os.path.relpath(caminho, pasta), "(ilegível)", 0, "-"))
    escrever_csv(f"carving_{CARIMBO}.csv", ["Ficheiro", "Extensão", "Bytes", "SHA-256"], linhas)
    if resultado.returncode:
        documento.add_paragraph(f"O PhotoRec terminou com o código {resultado.returncode}.")
    documento.add_paragraph(f"Ficheiros recuperados: {len(linhas)}, na pasta {pasta}. "
                            "Incluem ficheiros que ainda existem no sistema de ficheiros.")
    tabela(documento, ["Extensão", "Quantidade"], Counter(x[1] for x in linhas).most_common())


def tabela(documento, titulos, linhas):
    titulos = ajustar_cabecalhos(titulos)
    if not linhas:
        documento.add_paragraph("Sem resultados.")
        return
    grelha = documento.add_table(rows=1, cols=len(titulos))
    grelha.style = "Light Grid Accent 1"
    for celula, texto in zip(grelha.rows[0].cells, titulos):
        celula.text = texto
    for linha in linhas[:LIMITE_LINHAS]:
        for celula, valor in zip(grelha.add_row().cells, linha):
            celula.text = limpar(valor)
    if len(linhas) > LIMITE_LINHAS:
        documento.add_paragraph(f"Apresentadas {LIMITE_LINHAS} de {len(linhas)} linhas.")


def analisar_volume(documento, imagem, deslocamento, rotulo, csv_saida, csv_eventos, csv_utilizadores, csv_protegidos, pasta):
    global UNIDADE_DATAS
    documento.add_heading(rotulo, level=1)
    imagem.manipulador.seek(deslocamento + 3)
    if imagem.manipulador.read(8) == b"-FVE-FS-":
        documento.add_paragraph("VOLUME CIFRADO COM BITLOCKER: o conteúdo não foi analisado.")
        return 0, 0, 0
    try:
        sistema = pytsk3.FS_Info(imagem, offset=deslocamento)
        fat = e_fat(sistema)
        UNIDADE_DATAS = "hora local do dispositivo" if fat else "UTC"
        if fat:
            rotulo += " [FAT/exFAT: horas locais]"
            documento.add_paragraph(
                "ATENÇÃO: neste volume as datas são horas locais do equipamento que escreveu os "
                "ficheiros, sem fuso horário, e não UTC. A data de acesso só tem dia, e a de "
                "modificação tem resolução de 2 segundos.")
        registos, discrepancias = analisar_ficheiros(sistema)
    except (IOError, RuntimeError) as erro:
        documento.add_paragraph(limpar(f"Não foi possível analisar (cifrado, danificado ou não suportado): {erro}"))
        return 0, 0, 0
    for r in registos:
        csv_saida.writerow([rotulo, r["caminho"], r["tamanho"], formatar_data(r["criado"]),
                            formatar_data(r["modificado"]), formatar_data(r["acedido"]),
                            "sim" if r["eliminado"] else "não", r["sha256"]])
    eliminados = [r for r in registos if r["eliminado"]]
    documento.add_paragraph(f"Ficheiros: {len(registos)} | Eliminados: {len(eliminados)} | "
                            f"Discrepâncias de assinatura: {len(discrepancias)}")
    info, utilizadores, usb, historico, avisos = artefactos_windows(sistema, registos, pasta)
    seccoes = [
        ("Sistema operativo", ["Campo", "Valor"], info),
        ("Dispositivos USB", ["Dispositivo", "N.º de série"], usb),
        ("Histórico de navegação (Chrome/Edge)", ["Data (UTC)", "Utilizador", "URL", "Visitas"],
         sorted(historico, reverse=True)),
        ("Extensões mais frequentes", ["Extensão", "Quantidade"],
         Counter(r["extensao"] for r in registos).most_common(20)),
        ("Extensão não corresponde ao conteúdo",
         ["Caminho", "Esperado pela extensão", "Conteúdo indica", "Primeiros bytes", "SHA-256"],
         discrepancias),
        ("Ficheiros eliminados", ["Caminho", "Bytes", "Modificado (UTC)", "SHA-256"],
         [(r["caminho"], r["tamanho"], formatar_data(r["modificado"]), r["sha256"]) for r in eliminados]),
        ("Executáveis e scripts em perfis de utilizador", ["Caminho", "Modificado (UTC)", "SHA-256"],
         [(r["caminho"], formatar_data(r["modificado"]), r["sha256"]) for r in registos
          if r["extensao"] in EXECUTAVEIS and r["caminho"].lower().startswith("/users/")]),
        *cronologia(sistema, registos, rotulo),
    ]
    if any(r["caminho"].lower().startswith("/windows/system32/winevt/") for r in registos):
        eventos, avisos_eventos = analisar_eventos(sistema, registos, pasta, rotulo, csv_eventos)
        seccoes += eventos
        avisos += avisos_eventos
    contas_seccoes, avisos_contas = analisar_utilizadores(sistema, registos, pasta, rotulo, csv_utilizadores)
    seccoes = contas_seccoes + seccoes
    avisos += avisos_contas
    seccao_protegidos, avisos_protegidos = procurar_protegidos(sistema, registos, rotulo, csv_protegidos)
    seccoes.insert(0, seccao_protegidos)
    avisos += avisos_protegidos
    seccoes_meta, avisos_meta = recolher_metadados(sistema, registos, pasta, rotulo)
    seccoes += seccoes_meta
    avisos += avisos_meta
    seccoes_mime, avisos_mime = determinar_mime(sistema, registos, rotulo)
    seccoes += seccoes_mime
    avisos += avisos_mime
    conhecidos = {"URL": set(), "E-mail": set()}
    seccoes += procurar_urls_emails(sistema, registos, rotulo, conhecidos)
    if OPCOES.get("pesquisa_imagem"):
        seccoes += pesquisar_em_bruto(imagem, sistema, deslocamento, rotulo, conhecidos)
    if OPCOES.get("extrair_eliminados"):
        seccoes += extrair_eliminados(sistema, registos, rotulo)
    with capturar_stderr("proprietários"):
        seccoes_donos, avisos_donos = analisar_proprietarios(sistema, registos, pasta, rotulo)
    seccoes += seccoes_donos
    avisos += avisos_donos
    for titulo, cabecalhos, linhas in seccoes:
        documento.add_heading(titulo, level=2)
        tabela(documento, cabecalhos, linhas)
    for aviso in avisos:
        logging.warning("[aviso] %s: %s", rotulo, aviso)
        documento.add_paragraph(limpar(f"Aviso: {aviso}"))
    return len(registos), len(eliminados), len(discrepancias)


def principal():
    analisador = argparse.ArgumentParser(description="Relatório forense automático de imagens E01.")
    analisador.add_argument("imagem", nargs="?", help="ficheiro .E01")
    analisador.add_argument("--examinador", default="")
    analisador.add_argument("--caso", default="(a preencher)")
    analisador.add_argument("--carving", action="store_true", help="recuperar ficheiros com o PhotoRec")
    analisador.add_argument("--pesquisa-imagem", action="store_true",
                            help="pesquisar URLs e e-mails em todo o volume (lento)")
    analisador.add_argument("--versao", action="version", version=f"{APLICACAO} {VERSAO}")
    analisador.add_argument("--extrair-eliminados", action="store_true",
                            help="extrair o conteúdo dos ficheiros eliminados")
    analisador.add_argument("--destino", default=".", help="pasta onde criar a pasta do caso (pode ser noutro disco)")
    opcoes = analisador.parse_args()
    OPCOES["extrair_eliminados"] = opcoes.extrair_eliminados
    OPCOES["pesquisa_imagem"] = opcoes.pesquisa_imagem
    nome = (opcoes.imagem or input("Nome da imagem (.E01): ")).strip().strip('"')
    if not os.path.isfile(nome):
        sys.exit(f"Ficheiro não encontrado: {nome}")
    inicio_total = time.monotonic()
    inicio = datetime.now()
    carimbo = CARIMBO
    nome = os.path.abspath(nome)  # caminho absoluto, antes de mudar de pasta
    pasta_saida = os.path.join(os.path.abspath(opcoes.destino), f"caso_{carimbo}")
    os.makedirs(pasta_saida, exist_ok=True)
    os.chdir(pasta_saida)
    nome_log = f"analise_{carimbo}.log"
    logging.basicConfig(filename=nome_log, encoding="utf-8", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    logging.info("Início da análise: %s", " ".join(sys.argv))
    verificar_ferramentas(opcoes.carving)
    segmentos = pyewf.glob(nome)
    manipulador = pyewf.handle()
    manipulador.open(segmentos)
    imagem = ImagemEWF(manipulador)
    if not verificar_espaco(manipulador.get_media_size(), opcoes.carving, opcoes.extrair_eliminados):
        resposta = input("  Continuar mesmo assim? [s/N] ") if sys.stdin.isatty() else "n"
        if resposta.strip().lower() not in ("s", "sim"):
            logging.error("Análise cancelada por falta de espaço em disco.")
            sys.exit("Análise cancelada por falta de espaço em disco.")
    OPCOES["reservar_carving"] = 2 * manipulador.get_media_size() if opcoes.carving else 0
    documento = Document()
    seccao = documento.sections[0]
    seccao.left_margin = Cm(1.5)
    seccao.right_margin = Cm(1)
    seccao.header_distance = Cm(1)
    seccao.footer_distance = Cm(1)
    cabecalho = seccao.header.paragraphs[0]
    titulo = cabecalho.add_run("Relatório Preliminar de Análise Forense Digital")
    titulo.font.size = Pt(9)
    titulo.bold = True
    adicionar_rodape(documento)
    documento.styles["Normal"].font.size = Pt(10)
    tabela(documento, ["Campo", "Valor"], [
        ("Referência do caso", opcoes.caso), ("Examinador", opcoes.examinador or "(a preencher)"),
        ("Imagem", os.path.abspath(nome)), ("Segmentos", len(segmentos)),
        ("Tamanho do suporte (bytes)", manipulador.get_media_size()),
        ("Início da análise", inicio.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")),
        ("Ferramentas", f"Python {platform.python_version()}, libewf {pyewf.get_version()}, "
                        f"pytsk3 {pytsk3.get_version()}")])
    ambiente = ambiente_de_analise()
    documento.add_heading("Ambiente de análise (reprodutibilidade)", level=1)
    tabela(documento, ["Componente", "Versão / valor"], ambiente)
    for componente, valor in ambiente:
        logging.info("%s: %s", componente, valor)
    for pacote in sorted(metadata.distributions(), key=lambda d: d.metadata["Name"].lower()):
        logging.info("pacote %s==%s", pacote.metadata["Name"], pacote.version)
    documento.add_heading("Metadados da aquisição", level=1)
    tabela(documento, ["Campo", "Valor"], list(manipulador.get_header_values().items()))
    documento.add_heading("Integridade da prova", level=1)
    hashes, completo = verificar_integridade(manipulador)
    tabela(documento, ["Algoritmo", "Calculado", "Guardado na E01", "Resultado"], hashes)
    if not completo:
        documento.add_paragraph("ATENÇÃO: não foi possível ler a imagem na totalidade.")
    documento.add_heading("Ficheiros da imagem (E01)", level=2)
    hashes_segmentos = hash_dos_segmentos(segmentos)
    tabela(documento, ["Ficheiro", "Bytes", "SHA-256"], hashes_segmentos)
    validar_com_ficheiro_de_hashes(documento, nome, hashes, hashes_segmentos, completo)
    # Partições (se não houver tabela, trata a imagem como um único volume)
    documento.add_heading("Partições", level=1)
    volumes = []
    try:
        tabela_particoes = pytsk3.Volume_Info(imagem)
        sector = tabela_particoes.info.block_size
        linhas = []
        for p in tabela_particoes:
            descricao = p.desc.decode("utf-8", "replace")
            linhas.append((p.addr, descricao, p.start, p.len, p.len * sector))
            if p.flags == pytsk3.TSK_VS_PART_FLAG_ALLOC:
                volumes.append((p.start * sector, f"Volume {p.addr}: {descricao}"))
        tabela(documento, ["N.º", "Descrição", "Sector inicial", "Sectores", "Bytes"], linhas)
    except (IOError, RuntimeError):
        volumes = [(0, "Volume único")]
        documento.add_paragraph("Não foi detectada tabela de partições.")
    total = eliminados = suspeitos = 0
    nome_csv = f"inventario_{carimbo}.csv"
    nome_eventos = f"eventos_{carimbo}.csv"
    nome_utilizadores = f"utilizadores_{carimbo}.csv"
    nome_protegidos = f"protegidos_{carimbo}.csv"
    with tempfile.TemporaryDirectory() as pasta, \
            open(nome_protegidos, "w", newline="", encoding="utf-8-sig", errors="replace") as ficheiro_protegidos, \
            open(nome_utilizadores, "w", newline="", encoding="utf-8-sig", errors="replace") as ficheiro_utilizadores, \
            open(nome_eventos, "w", newline="", encoding="utf-8-sig", errors="replace") as ficheiro_eventos, \
            open(nome_csv, "w", newline="", encoding="utf-8-sig", errors="replace") as ficheiro_csv:
        csv_saida = csv.writer(ficheiro_csv, delimiter=";")
        csv_saida.writerow(ajustar_cabecalhos(["Volume", "Caminho", "Bytes", "Criado (UTC)",
                           "Modificado (UTC)", "Acedido (UTC)", "Eliminado", "SHA-256"], True))
        csv_eventos = csv.writer(ficheiro_eventos, delimiter=";")
        csv_eventos.writerow(["Volume", "Data (UTC)", "ID", "Evento", "Utilizador", "Origem", "Detalhe"])
        csv_utilizadores = csv.writer(ficheiro_utilizadores, delimiter=";")
        csv_utilizadores.writerow(["Volume", "Utilizador", "Modificado (UTC)", "Criado (UTC)",
                                   "Caminho", "Estado", "Observação"])
        csv_protegidos = csv.writer(ficheiro_protegidos, delimiter=";")
        csv_protegidos.writerow(["Volume", "Caminho", "Protecção", "Bytes", "Modificado (UTC)", "Estado"])
        for deslocamento, rotulo in volumes:
            print(f"  A analisar {rotulo}...")
            resultados = analisar_volume(documento, imagem, deslocamento, rotulo, csv_saida, csv_eventos, csv_utilizadores, csv_protegidos, pasta)
            total += resultados[0]
            eliminados += resultados[1]
            suspeitos += resultados[2]
    if opcoes.carving:
        executar_carving(documento, nome)
    documento.add_heading("Falhas durante a análise", level=1)
    if FALHAS:
        tabela(documento, ["Passo", "Falhas"], FALHAS.most_common())
        documento.add_paragraph(f"Detalhe no ficheiro {nome_log}. Os ficheiros em causa não foram "
                                "totalmente analisados nesses passos.")
    else:
        documento.add_paragraph("Nenhuma falha registada.")
    documento.add_heading("Resumo", level=1)
    estados = ", ".join(f"{h[0]}: {h[3]}" for h in hashes)
    documento.add_paragraph(f"Integridade: {estados}. Foram inventariados {total} ficheiros, "
                            f"{eliminados} eliminados e {suspeitos} com discrepâncias de assinatura. "
                            f"O inventário completo encontra-se em {nome_csv} "
                            f"e os eventos relevantes em {nome_eventos}.")
    documento.add_heading("Limitações", level=1)
    documento.add_paragraph(
        "Análise automática e preliminar: os resultados carecem de validação pelo examinador. "
        "Não inclui cópias sombra, Prefetch, Amcache, $UsnJrnl, outros navegadores além do Chrome "
        "e do Edge, correio PST/OST nem OCR, e não decifra volumes ou ficheiros protegidos. "
        "O carving só é feito com a opção --carving. A atribuição de ficheiros a utilizadores "
        "baseia-se na pasta do perfil e no proprietário, e não prova a autoria. Em volumes "
        "FAT/exFAT as datas são horas locais do equipamento. Os registos de transacções do "
        "Registo não são aplicados, e o conteúdo de ficheiros eliminados pode ter sido reescrito.")
    documento.add_heading("Conclusões do examinador", level=1)
    documento.add_paragraph("(a preencher)")
    agora = datetime.now().astimezone()
    documento.add_paragraph("Relatório preliminar, gerado automaticamente e sujeito a "
                            "validação pelo examinador.")
    documento.add_paragraph(f"Examinador: {opcoes.examinador or '______________________'}")
    documento.add_paragraph(f"Data e hora de geração: {agora:%Y-%m-%d %H:%M:%S} (UTC{agora:%z})")
    documento.add_paragraph("Assinatura: ______________________    Data da assinatura: ____/____/______")
    documento.add_paragraph(f"Duração da análise: {formatar_duracao(time.monotonic() - inicio_total)} "
                            "(até à gravação do relatório).")
    nome_relatorio = f"report_{carimbo}.docx"
    iniciar_passo("A gravar o relatorio e os manifestos de hashes")
    documento.add_heading("Ficheiros gerados", level=1)
    tabela(documento, ["Ficheiro", "Descrição"],
           [(f, descricao_csv(f, carimbo)) for f in sorted(glob.glob(f"*_{carimbo}.csv"))]
           + [(nome_log, "Registo da análise."),
              (f"indice_{carimbo}.html", "Índice com ligações para todos os ficheiros.")])
    documento.save(nome_relatorio)
    gerar_indice(carimbo, nome_relatorio, nome_log, nome, opcoes.caso, opcoes.examinador)
    logging.shutdown()  # fecha o log antes de calcular o hash
    ficheiros = [nome_relatorio, nome_log, f"indice_{carimbo}.html", *sorted(glob.glob(f"*_{carimbo}.csv"))]
    # Manifesto com o SHA-256 e SHA-512 do relatório e de todos os CSV desta execução
    nome_manifesto = f"hashes_{carimbo}"
    logging.info("Duração total da análise: %s", formatar_duracao(time.monotonic() - inicio_total))
    #ficheiros = [nome_relatorio, *sorted(glob.glob(f"*_{carimbo}.csv"))]
    ficheiros = [nome_relatorio, nome_log, *sorted(glob.glob(f"*_{carimbo}.csv"))]
    for algoritmo in ("sha256", "sha512"):
        with open(f"{nome_manifesto}.{algoritmo}", "w", encoding="utf-8") as manifesto:
            for ficheiro in ficheiros:
                resumo = hashlib.new(algoritmo)
                with open(ficheiro, "rb") as entrada:
                    while dados := entrada.read(BLOCO):
                        resumo.update(dados)
                manifesto.write(f"{resumo.hexdigest()} *{ficheiro}\n")
    print(f"Manifestos de hashes: {nome_manifesto}.sha256 e .sha512")
    manipulador.close()
    print(f"Relatório: {nome_relatorio}\nInventário: {nome_csv}\nEventos: {nome_eventos}\nUtilizadores: {nome_utilizadores}\nProtegidos: {nome_protegidos}\n")
    print(f"Todos os ficheiros estão em: {os.getcwd()}\n")
    print(f"Tempo total: {formatar_duracao(time.monotonic() - inicio_total)}\n")

if __name__ == "__main__":
    principal()
