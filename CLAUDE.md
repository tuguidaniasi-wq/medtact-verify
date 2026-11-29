# medtact-verify

Pagina publică de verificare a certificatelor MEDTACT (GitHub Pages, ramura `main`):
https://tuguidaniasi-wq.github.io/medtact-verify/?serie=SERIA

## Registrul are numele criptate. Nu scrie niciodată nume în clar.

`certificates.json` nu conține nume citibile și nici serii. Fiecare intrare are:
`id` (derivat din serie), `n` (numele criptat AES-GCM), `an`, `nr`, `data`, `loc`, `curs`, `trainer`.
Numele se poate citi doar cu seria de pe certificat. `index.html` face calculul în browser,
`tools/registru.py` face același calcul în Python. Cele două trebuie să rămână identice
(PBKDF2-SHA256, sare `medtact-registru-v1`, 150.000 de iterații, 48 de octeți: 16 pentru id, 32 pentru cheie).

## Cum adaugi certificate după un curs

1. Pune lista de cursanți într-un fișier temporar în afara repo-ului, de exemplu `/tmp/cursanti.json`:
   ```json
   [ {"nume": "PRENUME NUME", "data": "ZZ.LL.AAAA", "loc": "Iași"} ]
   ```
   Câmpuri opționale: `curs`, `trainer`, `serie` (doar dacă certificatul e deja tipărit cu o serie).
2. Rulează: `python3 tools/registru.py adauga /tmp/cursanti.json`
3. Scriptul generează seriile noi, de forma `MT-BLS-2027-0303-7KQX`, și le afișează cu linkul de verificare.
   Codul de 4 caractere de la final e aleatoriu și face seria imposibil de ghicit. **Seria afișată se tipărește
   pe certificat și în codul QR.** Fără codul final, certificatul nu poate fi verificat.
4. Verifică o serie: `python3 tools/registru.py verifica MT-BLS-2027-0303-7KQX`
5. Commit doar `certificates.json`, cu mesajul `Actualizare baza date certificate MedTact`. Șterge fișierul temporar.

Nu pune în repo liste de cursanți, exporturi sau copii ale registrului cu nume în clar: repo-ul e public.

## Alte pagini

- `expirari.html`: panou pentru Dan, fără link public, cu grupele și data de expirare (12 luni). Nu afișează nume.
- Site-ul medtact.ro citește `certificates.json` pentru cifrele de pe prima pagină (număr de certificate, zile, orașe).
  Nu schimba câmpurile `data` și `loc`.
