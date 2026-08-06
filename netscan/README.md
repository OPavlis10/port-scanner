# netscan

Výukový skener TCP portů v Pythonu. Vznikl jako projekt, u kterého jde
o pochopení toho, co se děje na síti, ne jen o výsledek. Každý modul má
komentáře vysvětlující, proč je něco udělané tak, jak je, a co přesně
se v daném okamžiku posílá po drátě.

Umí sken rozsahu portů TCP connect metodou, rozpoznání služby podle čísla
portu, banner grabbing, dopředný i reverzní DNS překlad včetně ověření
FCrDNS, dvě různé implementace paralelizace (asyncio a vlákna) k porovnání,
živý průběh skenu, barevnou tabulku výsledků a export do JSON nebo CSV.
Jako bonus obsahuje half-open SYN scan přes scapy.

## Upozornění k legálnosti

**Nástroj používej výhradně na systémech, ke kterým máš oprávnění.** To
znamená vlastní síť, vlastní laboratoř, virtuální stroje na svém počítači,
nebo cizí systém s prokazatelným písemným souhlasem provozovatele.

Skenování portů cizího systému bez souhlasu může být v Česku posuzováno
podle § 230 trestního zákoníku (neoprávněný přístup k počítačovému systému)
a obdobná ustanovení existují ve většině zemí. I když samotný sken nic
nerozbije, poskytovatel připojení ho může vyhodnotit jako porušení
podmínek služby.

Nástroj proto u veřejných IP adres vyžaduje explicitní potvrzení
(interaktivní dotaz nebo přepínač `-y`). U adres v privátních rozsazích
podle RFC 1918 a u loopbacku se neptá. Je to slabá překážka, kterou lze
obejít, a to je záměr: má přinutit člověka si uvědomit, kam míří, ne mu
v práci bránit.

Pro trénink slouží přiložený skript `demo_target.py`, který otevře několik
cvičných portů na `127.0.0.1`. Na tom si můžeš vyzkoušet všechno bez toho,
abys sáhl na cizí stroj.

## Instalace

```bash
git clone https://github.com/<uzivatel>/netscan.git
cd netscan
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Potřebuješ Python 3.10 nebo novější. Jediná povinná závislost je
[rich](https://github.com/Textualize/rich) kvůli barvám, tabulce a progress
baru. Bez ní nástroj běží také, jen vypisuje prostý text.

Pro bonusový SYN scan navíc:

```bash
pip install scapy
```

## Použití

```bash
# Cvičný cíl v jednom terminálu
python demo_target.py

# Sken ve druhém terminálu
python -m netscan 127.0.0.1 -p 20-25,2121,2525,8080,9999 -t 0.5
```

Ukázka skutečného výstupu:

```
netscan  2026-08-05 23:53:41
cíl:      127.0.0.1
PTR:      localhost  (FCrDNS ověřeno)
rozsah:   10 portů   timeout 0.5s   engine asyncio   souběžnost 500

  + 2121/tcp otevřený iprop
  + 2525/tcp otevřený unknown
  + 22/tcp otevřený ssh
  + 8080/tcp otevřený http-proxy
  + 9999/tcp otevřený unknown

┏━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Port ┃ Stav     ┃ Služba     ┃ Odezva ┃ Banner                               ┃
┡━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│   22 │ otevřený │ ssh        │   2 ms │ SSH-2.0-OpenSSH_8.9p1                │
│      │          │            │        │ Ubuntu-3ubuntu0.15                   │
│ 2121 │ otevřený │ iprop      │   2 ms │ 220 demo-ftp Server ready            │
│ 2525 │ otevřený │ unknown    │   2 ms │ 220 demo.local ESMTP Postfix (demo)  │
│ 8080 │ otevřený │ http-proxy │   2 ms │ HTTP/1.0 200 OK Server:              │
│      │          │            │        │ demo-http/0.1 Content-Length: 2 ok   │
│ 9999 │ otevřený │ unknown    │   2 ms │                                      │
└──────┴──────────┴────────────┴────────┴──────────────────────────────────────┘

5 otevřených  5 zavřených  0 filtrovaných  0 chyb   z 10 portů za 0.51 s
průchodnost: 20 portů/s (asyncio)
```

Na tomhle výstupu jsou dobře vidět tři věci, kvůli kterým projekt vznikl.
Port 2121 systém označil jako "iprop", protože to tak má zapsané
`/etc/services`, ale ve skutečnosti tam běží FTP podobná služba. Číslo
portu je tedy jen hypotéza a rozhoduje až banner. Port 8080 by bez našeho
HTTP dotazu mlčel, protože u HTTP mluví první klient. Port 9999 je otevřený,
ale banner nemá, což je běžné u binárních protokolů.

### Přepínače

```
python -m netscan CÍL [volby]

  -p, --ports        1-1024 | 22,80,443 | top (100 nejčastějších) | all
  -t, --timeout      timeout jednoho pokusu v sekundách (výchozí 1.0)
  -c, --concurrency  počet souběžných spojení / vláken (výchozí 500)
      --engine       asyncio | threads
      --syn          half-open SYN scan přes scapy, vyžaduje root
      --no-banner    nečíst bannery (rychlejší, méně stopy v logu)
      --show-closed  vypsat i zavřené porty
  -6, --ipv6         preferovat IPv6
  -o, --output       uložit do souboru (formát podle přípony)
      --format       auto | json | csv
  -q, --quiet        jen tabulka
      --no-color     bez barev
  -y, --yes          potvrdit oprávnění bez dotazu
```

Několik typických příkazů:

```bash
# rychlý přehled nejčastějších portů na vlastním routeru
python -m netscan 192.168.1.1 -p top -t 0.5

# kompletní sken vlastního serveru s exportem
python -m netscan 10.0.0.5 -p all -t 0.3 -c 2000 -o sken.json

# porovnání obou enginů na stejném cíli
python -m netscan 10.0.0.5 -p 1-2000 --engine asyncio --no-banner
python -m netscan 10.0.0.5 -p 1-2000 --engine threads --no-banner

# SYN scan (nedokončí handshake, potřebuje root)
sudo python -m netscan 192.168.1.10 -p top --syn
```

Návratové kódy: 0 úspěch, 2 chybný vstup nebo DNS, 3 nepotvrzené oprávnění,
4 chybí oprávnění nebo scapy, 5 chyba sítě, 6 chyba zápisu, 130 přerušeno.

## Architektura

Kód je rozdělený podle odpovědnosti tak, aby se dala každá část použít
i samostatně a aby šla vyměnit bez zásahu do zbytku.

```
netscan/
  __init__.py           verze balíčku
  __main__.py           spuštění přes python -m netscan
  cli.py                argparse, validace vstupu, orchestrace
  scanner.py            TCP connect scan (asyncio + vlákna), banner grabbing
  syn_scan.py           bonus: half-open SYN scan přes scapy
  dns_utils.py          dopředný a reverzní překlad, FCrDNS
  services.py           tabulka portů a služeb, probe řetězce
  output_formatter.py   tabulka, progress bar, export JSON/CSV
demo_target.py          bezpečný cvičný cíl na 127.0.0.1
tests/test_netscan.py   testy proti loopbacku, bez závislosti na internetu
```

Tok dat je jednosměrný. `cli.py` přečte argumenty, nechá `dns_utils`
přeložit cíl na jednu konkrétní IP adresu, ověří oprávnění a předá seznam
portů do `scanner.scan_ports`. Ten vrací seznam objektů `PortResult`
a souhrn `ScanStats`, které `output_formatter` zobrazí nebo uloží.

Klíčové rozhodnutí je callback `on_result`. Scanner neví nic o barvách ani
o progress baru, jen po každém dokončeném portu zavolá funkci, kterou
dostal. Progress bar si ji dodá sám. Díky tomu jde scanner použít jako
knihovnu ve vlastním skriptu:

```python
from netscan.scanner import scan_ports

results, stats = scan_ports("192.168.1.1", range(1, 1025), timeout=0.5)
for r in results:
    if r.is_open:
        print(r.port, r.service, r.banner)
```

Druhé rozhodnutí je, že DNS překlad proběhne přesně jednou, před skenem.
Kdyby scanner dostával jméno, ptal by se resolveru u každého portu znovu
a při skenu 65 tisíc portů by to znamenalo 65 tisíc DNS dotazů.

`syn_scan.syn_scan` vrací záměrně stejné typy jako `scanner.scan_ports`,
takže zbytek programu nemusí vědět, kterou metodou se skenovalo.

## Co se na tom dá naučit

**TCP handshake a stavy portu.** Otevřený port odpoví SYN/ACK, zavřený
pošle RST, filtrovaný neodpoví nic a vyprší timeout. Rozdíl mezi "zavřený"
a "filtrovaný" je zásadní: zavřený znamená, že cíl žije a slušně odpověděl,
filtrovaný znamená, že někdo po cestě paket zahodil a my nevíme nic.

**Timeout je parametr měření, ne detail.** Stejný port vyjde jako filtered
při timeoutu 0.2 s a jako otevřený při 2 s, pokud je linka pomalá. Proto se
timeout ukládá do reportu, jinak se výsledek za měsíc nedá interpretovat.

**Číslo portu nic negarantuje.** Přiřazení portů službám je konvence IANA,
ne technické pravidlo. Skutečnou identitu služby prozradí až banner, a i ten
se dá zfalšovat.

**Protokoly se dělí na dvě skupiny.** U SSH, FTP, SMTP, VNC nebo MySQL mluví
první server a stačí číst. U HTTP nebo PostgreSQL mluví první klient
a musíme poslat probe, jinak se dočkáme jen timeoutu.

**Reverzní DNS není opačné hledání.** PTR záznam žije ve zvláštní doméně
`in-addr.arpa` s pozpátku zapsanými oktety a spravuje ho vlastník rozsahu
IP, ne vlastník domény. Proto PTR často chybí a proto se dělá kontrola
FCrDNS, tedy zpětný překlad PTR jména na IP.

**GIL vadí u výpočtů, ne u čekání.** Sken portů je I/O-bound, vlákno při
čekání na socket GIL uvolní. Proto vlákna fungují i v Pythonu, jen narazí
na jiný strop: každé vlákno stojí paměť a přepínání kontextu dělá jádro.
Asyncio proti tomu udrží tisíce souběžných čekání v jednom vlákně.

**Naměřený rozdíl obou enginů.** Na 2000 filtrovaných portech s timeoutem
1 s dala asyncio verze při souběžnosti 2000 zhruba 1870 portů/s, zatímco
threadová verze zvládla asi 490 portů/s, protože je záměrně zastropovaná
na 500 vláknech. Na loopbacku, kde všechny porty odpoví okamžitě, jsou obě
varianty srovnatelné a vlákna dokonce mírně vedou, protože odpadá režie
event loopu. Rozdíl tedy nedělá technologie sama o sobě, ale to, kolik
souběžných čekání si můžeš dovolit.

**Semafor není detail.** Bez omezení souběžnosti si program vyžádá tolik
socketů, kolik je portů, a narazí na limit file descriptorů (`EMFILE`).
Nástroj tuhle chybu rozpoznává a poradí snížit `--concurrency`.

**Vstup od cizího serveru se nesmí důvěřovat.** Banner může obsahovat ANSI
escape sekvence, které rozhodí terminál, nulové bajty nebo neplatné UTF-8.
Proto se dekóduje tolerantně, filtrují se netisknutelné znaky a délka se
ořezává.

**SYN scan a raw sockety.** Aby šlo poslat vlastnoručně poskládaný TCP
paket s konkrétními příznaky, je potřeba raw socket a s ním root nebo
capability `CAP_NET_RAW`. Běžné socket API nastavení příznaků nedovolí,
protože o hlavičku se stará jádro.

## Testy

```bash
python -m unittest discover -s tests -v
```

Testy nepotřebují internet. Zvedají skutečný socket na loopbacku a ověřují,
že oba enginy najdou otevřený port, přečtou banner a označí sousední port
jako zavřený. Dál pokrývají parsování rozsahů portů a čištění banneru.

## Kam projekt rozšířit dál

Přirozené další kroky, pokud tě téma chytne: čtení TLS certifikátu na
šifrovaných portech (vyžaduje dokončit TLS handshake, `ssl.SSLContext`),
UDP sken (chová se úplně jinak, protože absence odpovědi je běžná a stavy
se odvozují z ICMP port unreachable), rozpoznávání služby podle otisku
odpovědi místo podle čísla portu, sken celého rozsahu IP s předchozím
ping sweepem, a omezení rychlosti, aby sken nezahltil linku.

## Licence

MIT, viz soubor LICENSE.
