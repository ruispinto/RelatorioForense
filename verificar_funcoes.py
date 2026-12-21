import ast
import collections

with open("relatorio_forense.py", encoding="utf-8") as ficheiro:
    arvore = ast.parse(ficheiro.read())

funcoes = [n for n in arvore.body if isinstance(n, ast.FunctionDef)]

print("Funções de pesquisa e os seus parâmetros:")
for n in funcoes:
    if n.name in ("procurar_em_bytes", "achados_em_bytes", "pesquisar_em_blocos", "procurar_urls_emails"):
        print(f"  linha {n.lineno}: {n.name}({', '.join(a.arg for a in n.args.args)})")

repetidas = {k: v for k, v in collections.Counter(n.name for n in funcoes).items() if v > 1}
print("\nFunções definidas mais de uma vez (só a última conta):", repetidas or "nenhuma")
