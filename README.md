# Relatório Forense

Aplicação de linha de comando, em Python, que gera automaticamente um **relatório forense preliminar** em `.docx` (editável - formato do **Word**) a partir de uma imagem de disco **E01**.
 
**Versão:** `v1.01.003-20261224`
 
> **Aviso:** o relatório é gerado automaticamente e é **preliminar**. Os resultados têm de ser validados pelo examinador, de preferência com uma segunda ferramenta (por exemplo, o Autopsy). Utilize a aplicação apenas em suportes que tenha autorização para analisar.
 
## Funcionalidades
 
**Aquisição e integridade**
- Leitura de imagens E01 (apenas em modo de leitura) e metadados da aquisição
- Verificação de integridade: recalcula MD5, SHA-1 e SHA-256 e compara-os com os guardados na E01
 
**Sistema de ficheiros**
- Partições e inventário de ficheiros (NTFS, FAT, exFAT), incluindo ficheiros eliminados
- Cronologia com todas as datas de cada ficheiro (criado, modificado, alterado MFT, acedido e eliminado, este último quando existe na Reciclagem), com aviso de hora local em volumes FAT/exFAT
- Tipo MIME de cada ficheiro e detecção de extensões que não correspondem ao conteúdo
- Metadados NTFS (`$STANDARD_INFORMATION` e `$FILE_NAME`, fluxos de dados alternativos, `Zone.Identifier`) e metadados internos dos ficheiros (ExifTool)
- Proprietário de cada ficheiro (SID) em volumes NTFS
 
**Artefactos do Windows**
- Versão do sistema, nome do computador, dispositivos USB e contas locais (SAM)
- Perfis de utilizador, ficheiros abertos recentemente e ficheiros alterados em cada perfil
- Histórico de navegação do Chrome e do Edge
- Registos de eventos (`.evtx`): inícios de sessão, serviços instalados, tarefas agendadas, registos apagados, entre outros
 
**Pesquisa de conteúdo**
- Ficheiros protegidos por palavra-passe (ZIP, 7z, RAR, Office, PDF) e volumes BitLocker
- URLs e endereços de e-mail em tabelas separadas, incluindo PDF, arquivos (zip, gz, bz2, xz, tar, 7z), RTF, `.eml` e `.msg`
- Pesquisa opcional em todo o volume (`--pesquisa-imagem`), para encontrar o que já não pertence a nenhum ficheiro
- Recuperação opcional de ficheiros (*carving*) com o PhotoRec (`--carving`)
- Extracção opcional do conteúdo dos ficheiros eliminados, com o caminho original (`--extrair-eliminados`)
- Verificação prévia do espaço em disco disponível
 
**Fiabilidade e rastreabilidade**
- Ficheiro `.log` com avisos e falhas, e tabela de falhas no relatório
- Registo do ambiente de análise: comando, SHA-256 do script, versões das bibliotecas e do ExifTool
- Manifestos de hashes (`.sha256` e `.sha512`) do relatório, do log e dos CSV gerados
- Barra de progresso e tempo total da análise
 
## Requisitos
 
- Python 3.10 ou superior
- ExifTool (obrigatório)
- PhotoRec / TestDisk (apenas para `--carving`)
 
As instruções completas de instalação, incluindo os problemas habituais em Windows, estão em [`LEIA-ME.txt`](LEIA-ME.txt).
 
## Instalação
 
```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
winget install -e --id OliverBetz.ExifTool
```
 
Abra um novo terminal depois de instalar o ExifTool e confirme com `exiftool -ver`.
 
## Utilização
 
```powershell
python relatorio_forense.py imagem.E01 --examinador "Nome" --caso "CASO-001"
```
 
Se não indicar a imagem, a aplicação pede o nome.
 
| Opção | Descrição |
|---|---|
| `--examinador NOME` | nome do examinador (fica em branco no relatório se não for indicado) |
| `--caso REF` | referência do caso |
| `--carving` | recupera ficheiros com o PhotoRec (exige espaço em disco, pelo menos o dobro do suporte) |
| `--pesquisa-imagem` | pesquisa URLs e e-mails em todo o volume (lenta) |
| `--extrair-eliminados` | extrai o conteúdo dos ficheiros eliminados, mantendo o caminho original (verifica o espaço em disco) |
| `--destino` | caminho/pasta onde criar a pasta do caso |

 
Para várias imagens, em PowerShell:
 
```powershell
Get-ChildItem "C:\caminho\das\imagens\*.E01" | ForEach-Object { python relatorio_forense.py $_.FullName }
```
 
## Ficheiros gerados
 
Cada análise cria uma pasta `caso_AAAAMMDD_HHMMSS/` com todos os ficheiros abaixo, cujos nomes incluem o mesmo carimbo `AAAAMMDD_HHMMSS`. Para entregar um caso, basta copiar a pasta.
 
| Ficheiro | Conteúdo |
|---|---|
| `report_<carimbo>.docx` | relatório editável |
| `indice_<carimbo>.html` | índice com a descrição e a ligação de cada ficheiro |
| `analise_<carimbo>.log` | avisos, falhas e ambiente de análise |
| `hashes_<carimbo>.sha256` / `.sha512` | hashes do relatório, do log e dos CSV |
| `inventario_`, `cronologia_`, `eventos_`, `utilizadores_`, `protegidos_`, `mime_`, `metadados_sistema_`, `metadados_internos_`, `proprietarios_`, `urls_emails_<carimbo>.csv` | dados completos, sem o limite de linhas do relatório |
| `carving_<carimbo>/` e `carving_<carimbo>.csv` | ficheiros recuperados e respectivos hashes (com `--carving`) |
| `eliminados_<carimbo>/` e `eliminados_extraidos_<carimbo>.csv` | ficheiros eliminados extraídos e respectivos hashes (com `--extrair-eliminados`) |
 
## Limitações
 
- O sistema de ficheiros não regista quem alterou um ficheiro: a associação a utilizadores baseia-se na pasta do perfil e no proprietário (SID), e não prova a autoria.
- Em FAT/exFAT as datas são horas locais do equipamento, sem fuso horário.
- Não analisa cópias sombra, Prefetch, Amcache, `$UsnJrnl`, Firefox, correio PST/OST, nem faz OCR.
- Não decifra volumes cifrados (BitLocker, VeraCrypt) nem ficheiros com palavra-passe.
- As tabelas do `.docx` mostram no máximo 200 linhas; os CSV têm tudo.
- A detecção por assinaturas e por MIME pode produzir falsos positivos.
 
## Boas práticas
 
- Trabalhe sempre sobre uma **cópia** da imagem e mantenha o original com o hash verificado.
- Execute a aplicação numa **máquina virtual isolada e sem rede**: os ficheiros recuperados podem ser malware, e as bibliotecas de leitura também podem ter vulnerabilidades.
- Antes de usar o relatório, valide a aplicação com uma imagem de conteúdo conhecido.
- Guarde as versões exactas usadas: `pip freeze > requirements-validado.txt`.
 
## Licença
 
© 2026 [nome do autor]. Este trabalho está licenciado sob a licença
[Creative Commons Atribuição-NãoComercial-SemDerivações 4.0 Internacional (CC BY-NC-ND 4.0)](https://creativecommons.org/licenses/by-nc-nd/4.0/).
 
[![CC BY-NC-ND 4.0](https://licensebuttons.net/l/by-nc-nd/4.0/88x31.png)](https://creativecommons.org/licenses/by-nc-nd/4.0/)
 
Em resumo, pode copiar e redistribuir o código, em qualquer meio ou formato, desde que:
 
- **Atribuição:** indique o autor, inclua a ligação para a licença e a versão utilizada;
- **Não comercial:** não o utilize para fins comerciais;
- **Sem derivações:** não o modifique, transforme nem crie obras derivadas a partir dele.
 
Este resumo não substitui o texto integral da licença, disponível na ligação acima.
