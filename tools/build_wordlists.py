"""Genera crates/vault-core/wordlists/{es,en}.txt a partir de las fuentes originales.

Uso: python -I tools/build_wordlists.py <wordlist_es.txt> <eff_large_wordlist.txt> <dir_salida>
Solo desarrollo: no forma parte de la aplicacion. El resultado es determinista.
Fuentes, licencias y cambios: crates/vault-core/wordlists/LICENSES.md
"""
import hashlib, pathlib, re, sys

ES_SHA = "20e7e54f4d1fa1d7e23aca0d11002ef42b1ac140ff9f3494b8e2f5f0ad686c35"
EN_SHA = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
TARGET = 7776

# Insultos, terminos sexuales o violentos y figuras o grupos sensibles.
BLOCKED = set("""hitler stalin gadafi saddam sadam hussein husein hamas batasuna putin franco
terrorista nazi nazis puta putas puto putos mierda coño joder culo culos pene penes vagina
semen violar violador violadas sexo sexual sexuales porno aborto cadaver suicidio suicida
asesino asesina asesinos asesinar matarla matarle matarme matarse polla tetas teta zorra
marica maricon cabron cabrones orgasmo racista sida negros judios fascista orina heces
muerto muertos muerta muertas genocida masacre tortura torturas verga pedofilo incesto
nalgas nalga prostituta burdel erotica erotico heroina cocaina""".split())

def foreign(w):
    """Indicios de sigla o grafia no espanola; mas alto = se elimina antes."""
    s = 0
    s += 9 * (not re.search("[aeiou]", w))
    s += 6 * bool(re.fullmatch("[xvi]+", w))
    s += 3 * bool(re.search("[kw]", w))
    s += 3 * bool(re.search(r"([bdfgjkmpqstvwxyz])\1|nn|oo|ee|aa|uu", w))
    s += 2 * bool(re.search("sh|th|ph|gh|ck|tz|sch|ou|eau|oux", w))
    s += 3 * bool(re.match("s[bcdfgklmnpqrstvwxz]|[bcdfgjklmnpqrstvwxz]{3}", w))
    s += 2 * bool(re.search("[bcfghkmpqtvwxy]$|[^aeiou]{2}$", w))
    s += 2 * bool(re.search("q(?!u[ei])", w))
    return s

def read(path, sha):
    raw = pathlib.Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha:
        sys.exit(f"SHA-256 inesperado: {path}")
    return [l.split()[-1] for l in raw.decode("ascii").splitlines() if l.strip()]

def write(path, words):
    data = ("\n".join(words) + "\n").encode("ascii")
    pathlib.Path(path).write_bytes(data)
    print(path, len(words), hashlib.sha256(data).hexdigest())

es = read(sys.argv[1], ES_SHA)
en = read(sys.argv[2], EN_SHA)
need = len(es) - TARGET
drop = {w for w in es if w in BLOCKED}
rank = sorted((w for w in es if w not in drop),
              key=lambda w: (-foreign(w), hashlib.sha256(w.encode()).digest()))
drop |= set(rank[:need - len(drop)])
print("eliminadas", len(drop), "| bloqueadas", len(drop & BLOCKED), "| puntuacion minima", min(foreign(w) for w in drop - BLOCKED))
if "-v" in sys.argv: print(" ".join(sorted(drop)))
out = pathlib.Path(sys.argv[3])
write(out / "es.txt", sorted(w for w in es if w not in drop))
write(out / "en.txt", sorted(w for w in en if re.fullmatch("[a-z]+", w)))
