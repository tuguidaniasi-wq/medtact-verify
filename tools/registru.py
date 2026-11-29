#!/usr/bin/env python3
"""Registrul de certificate MEDTACT, cu numele cursanților criptate.

Numele unui cursant se poate citi doar cu seria de pe certificatul lui.
Din serie se derivă (PBKDF2-SHA256, 150.000 de iterații) un identificator public
și o cheie AES-GCM. Pagina index.html face exact același calcul în browser.

Comenzi:
  python3 tools/registru.py adauga cursanti.json   adaugă certificate noi și afișează seriile
  python3 tools/registru.py verifica SERIE         verifică o serie, ca pagina de verificare
  python3 tools/registru.py migreaza               criptează intrările vechi, cu nume în clar

Fișierul cursanti.json (NU se pune în repo) arată așa:
  [ {"nume": "ANDREI BALTĂ", "data": "25.02.2027", "loc": "Iași"}, ... ]
Câmpuri opționale: "curs", "trainer", "serie" (doar dacă seria e deja tipărită).
"""
import base64, hashlib, json, os, secrets, sys

REG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "certificates.json")
SALT = b"medtact-registru-v1"
ITER = 150000
ALFABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # fără 0/O și 1/I, ca seria să se citească ușor
CURS_IMPLICIT = "Curs de prim ajutor de bază cu modul BLS conform ERC 2025"


def deriva(serie):
    dk = hashlib.pbkdf2_hmac("sha256", serie.strip().upper().encode(), SALT, ITER, dklen=48)
    return dk[:16].hex(), dk[16:]


def cripteaza(serie, nume):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    cid, cheie = deriva(serie)
    iv = secrets.token_bytes(12)
    ct = AESGCM(cheie).encrypt(iv, json.dumps({"nume": nume}, ensure_ascii=False).encode(), None)
    return cid, base64.b64encode(iv + ct).decode()


def decripteaza(serie, n):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _, cheie = deriva(serie)
    raw = base64.b64decode(n)
    return json.loads(AESGCM(cheie).decrypt(raw[:12], raw[12:], None))["nume"]


def citeste():
    with open(REG, encoding="utf-8") as f:
        return json.load(f)


def scrie(db):
    with open(REG, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=1)
        f.write("\n")


def intrare(serie, nume, data, loc, curs, trainer, nr, an):
    cid, n = cripteaza(serie, nume)
    return {"id": cid, "n": n, "an": an, "nr": nr, "data": data, "loc": loc, "curs": curs or CURS_IMPLICIT, "trainer": trainer or "Dan Țugui"}


def migreaza():
    db, nou, schimbate = citeste(), [], 0
    for c in db:
        if "serie" in c and "nume" in c:
            p = c["serie"].split("-")
            an = int(p[2]) if len(p) > 2 and p[2].isdigit() else None
            nr = int(p[3]) if len(p) > 3 and p[3].isdigit() else None
            nou.append(intrare(c["serie"], c["nume"], c["data"], c["loc"], c.get("curs"), c.get("trainer"), nr, an))
            schimbate += 1
        else:
            nou.append(c)
    scrie(nou)
    print(f"Criptate: {schimbate} din {len(db)} intrări.")


def adauga(fisier):
    with open(fisier, encoding="utf-8") as f:
        cursanti = json.load(f)
    db = citeste()
    rezultat = []
    for c in cursanti:
        an = int(c["data"].split(".")[2])
        if c.get("serie"):
            serie = c["serie"].strip().upper()
            p = serie.split("-")
            nr = int(p[3]) if len(p) > 3 and p[3].isdigit() else None
        else:
            nr = max([x.get("nr") or 0 for x in db if x.get("an") == an] + [0]) + 1
            serie = f"MT-BLS-{an}-{nr:04d}-" + "".join(secrets.choice(ALFABET) for _ in range(4))
        cid, _ = deriva(serie)
        if any(x.get("id") == cid for x in db):
            sys.exit(f"Seria {serie} există deja în registru. Nu am adăugat nimic.")
        db.append(intrare(serie, c["nume"], c["data"], c["loc"], c.get("curs"), c.get("trainer"), nr, an))
        rezultat.append((serie, c["nume"]))
    scrie(db)
    print(f"Adăugate {len(rezultat)} certificate. Seriile de tipărit pe certificate:")
    for serie, nume in rezultat:
        print(f"  {serie}  {nume}  https://tuguidaniasi-wq.github.io/medtact-verify/?serie={serie}")


def verifica(serie):
    cid, _ = deriva(serie)
    for c in citeste():
        if c.get("id") == cid:
            print(f"Valid: {decripteaza(serie, c['n'])}, curs din {c['data']}, {c['loc']}")
            return
        if c.get("serie", "").upper() == serie.strip().upper():
            print(f"Valid (necriptat): {c['nume']}")
            return
    print("Negăsit.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    cmd = sys.argv[1]
    if cmd == "migreaza":
        migreaza()
    elif cmd == "adauga" and len(sys.argv) == 3:
        adauga(sys.argv[2])
    elif cmd == "verifica" and len(sys.argv) == 3:
        verifica(sys.argv[2])
    else:
        sys.exit(__doc__)
