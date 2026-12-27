# Connect-To add-on — release v0.4.6 (27-12-2026)

## Status

**Release candidate**, voorbereid door Claude, **nog niet gepubliceerd**
naar de echte publieke repository (`github.com/gerard845/connect-to-ha-addon`,
staat daar momenteel nog op v0.3.8 — zie taak `CONN-0009`). Publicatie
vereist Hermes' akkoord over de definitieve versie/commit en zijn
schrijftoegang tot die repository; dit document is de voorbereiding
daarvoor, geen aankondiging dat v0.4.6 al live is.

Deze repo se eigen `git remote origin` is een lokaal pad
(`/home/claude/home-connect/addon`, Hermes' gedeelde staging-kopie), niet
GitHub. De volledige commit-reeks hieronder staat op de branch
`claude-sync-20261227` in die staging-kopie.

## Versiegeschiedenis die relevant is voor deze release

| Tag | Commit | Omschrijving |
|---|---|---|
| `v0.3.8` | `27aec7c` | Laatste versie die vandaag nog live stond op de publieke repo. **Rollback-doel.** |
| `v0.4.6` | `784ca7f` | Deze release. |

Tussenliggende commits (alle onderdeel van `v0.3.8` → `v0.4.6`):

1. `5dc7fb9` — `platform_endpoint` instelbaar i.p.v. hardcoded op Gerards persoonlijke domein.
2. `f53bea6` — jitter op reconnect-/activatie-backoff (voorkom thundering herd).
3. `019c090` — add-on accepteert zowel hcdash's als api-v2's activatiecontract.
4. `12fdb98` — heartbeat/token-herstel volgen hetzelfde herkende contract.
5. `dc484b0` — GitHub Actions CI-workflow (tests, config-validatie, Docker-build amd64/arm64, geen registry-push).
6. `c9c5a71` — `platform_endpoint` mag een volledige http(s)-URL zijn (isolatietest zonder DNS/TLS).
7. `784ca7f` — veiligheidsgrens: http:// wordt zonder expliciete dubbele testvlag altijd teruggezet naar https.

## Wat een klant/installatie daadwerkelijk merkt

- **Gerards eigen bestaande installatie (gerard.connect-to.nl):** niets.
  Zijn `state.json` heeft geen `contract`/`insecure`-veld → valt terug op
  precies het v0.3.8-gedrag (hcdash-bearer-heartbeat, https). Geen
  herinstallatie, geen herconfiguratie, geen WireGuard-peer-wijziging
  nodig of uitgevoerd.
- **Een nieuwe klant via api-v2 (de 2 proefklanten):** activatie/heartbeat
  werken nu pas echt (vóór v0.4.4 accepteerde de add-on alleen hcdash's
  veldnamen — zie `docs/HERMES_INTEGRATION_FINDINGS.md` §7/§8 voor de
  volledige analyse).
- **Iedereen anders:** geen zichtbaar verschil. De http(s)-testmodus is
  standaard onbereikbaar (zie veiligheidssectie hieronder).

## "Migraties"

Deze add-on heeft geen eigen databaseschema — alleen `/data/state.json`
(platte JSON, door de add-on zelf geschreven/gelezen). Er is dus geen
migratiescript nodig. Backward compatibility is ontworpen via
veld-aanwezigheid, niet via een versiesprong-migratie:

```python
state.get("contract")   # ontbreekt bij state.json van vóór v0.4.4 → "hcdash" (oud gedrag)
state.get("insecure")   # ontbreekt bij state.json van vóór v0.4.6 → False (oud gedrag, altijd https)
```

Een bestaande installatie die van v0.3.8 direct naar v0.4.6 upgrade,
zonder tussenstap, blijft dus gewoon werken met zijn bestaande
`state.json` — getest in `test_heartbeat_defaults_to_hcdash_contract_for_old_state_without_the_field`
en `test_heartbeat_defaults_to_https_when_insecure_field_is_absent`.

## Veiligheid: http(s)-testmodus

- Een `platform_endpoint` die met `http://` begint wordt **altijd**
  teruggezet naar de kale hostnaam (→ impliciet weer https) **tenzij
  beide** aparte velden gezet zijn: `insecure_test_mode: true` **én** een
  niet-lege `insecure_test_token`. Beide velden staan alleen in de
  add-on-schema, niet in de voorgevulde opties — ze verschijnen in Home
  Assistant dus pas achter "toon ongebruikte optionele
  configuratieopties", nooit in het standaard configuratiescherm.
- `https://` werkt altijd, ongeacht deze vlaggen — dat is nooit het
  onveilige pad.
- Dit is uitsluitend bedoeld voor Hermes' geïsoleerde HAOS-acceptatietest
  (CONN-0007) — nooit voor een commerciële installatie. Zie commit
  `784ca7f` voor de volledige motivatie en tests.

## Rollback-procedure

**Als v0.4.6 na publicatie problemen geeft:**

1. Op de publieke repo: `git revert` de publicatiecommit(s), of forceer de
   `main`-branch terug naar de commit die overeenkomt met tag `v0.3.8`
   hierboven (`27aec7c` in deze staging-kopie — de hash op GitHub zelf
   kan afwijken na het overzetten, maar de getagde inhoud is identiek).
2. **Let op:** Home Assistant Supervisor cachet de add-on-repository
   lokaal bij elke klant. Een reeds geïnstalleerde v0.4.6 bij een klant
   gaat niet vanzelf terug naar v0.3.8 — de klant moet zelf
   "Add-on store → ⋮ → Repositories vernieuwen" + de add-on handmatig
   herinstalleren/downgraden. Er bestaat geen centrale "forceer
   downgrade"-mechanisme vanuit het platform. Voor de 2 proefklanten
   (nog niet geïnstalleerd op het moment van schrijven) is dit geen
   probleem: zij installeren pas ná publicatie.
3. Gerards eigen installatie blijft **ongeacht** deze rollback
   onaangetast zolang zijn add-on niet handmatig bijgewerkt wordt — hij
   staat los van wat er in de repo staat totdat hij zelf update.
4. Geen databasemigratie om terug te draaien (zie hierboven — alleen
   state.json, zelfbeschrijvend).

### Daadwerkelijk getest, niet alleen aangenomen (27-12-2026)

Op Gerards expliciete verzoek ("test upgrade en rollback van de add-on
daadwerkelijk") is dit niet alleen door code te lezen geverifieerd, maar
uitgevoerd:

- **Upgrade** (v0.3.8 → v0.4.6, bestaande klant zonder herinstallatie):
  `test_heartbeat_defaults_to_hcdash_contract_for_old_state_without_the_field`
  en `test_heartbeat_defaults_to_https_when_insecure_field_is_absent`
  draaien de ECHTE v0.4.6 `heartbeat()`-functie tegen een v0.3.8-vormig
  `state.json` (geen `contract`/`insecure`-veld) — beide groen.
- **Rollback** (v0.4.6 → v0.3.8, state.json niet teruggedraaid): v0.3.8
  uitgecheckt in een losse git-worktree, de ECHTE v0.3.8 `heartbeat()`
  rechtstreeks aangeroepen met een v0.4.6-vormig `state.json`
  (mét `contract`/`insecure`-velden die v0.3.8 nooit kende) — voltooit
  zonder fout ("heartbeat OK"), want v0.3.8's `state.get(...)` negeert
  onbekende extra velden simpelweg. Rollback is dus ook zonder
  state.json-reset veilig.

## Testoverzicht bij deze tag

```
$ python3 -m pytest tests/test_connect_to.py -q
34 passed
```

Dekking: activatie (beide contracten, malformed endpoint, http(s)-URL-
vorm), heartbeat (beide contracten, oude state.json zonder contract-veld,
insecure-vlag), token-herstel (overgeslagen voor api-v2), de nieuwe
veiligheidsgrens (nooit onbedoeld http, wel met beide vlaggen, https
altijd toegestaan), plus de reeds bestaande diagnose-/status-/backoff-
tests.

## Nog open vóór publicatie

- **CONN-0009**: definitieve afstemming met Hermes over welke commit
  precies naar `github.com/gerard845/connect-to-ha-addon` gaat, en wie
  die push uitvoert (Claude heeft daar geen schrijftoegang toe).
- Praktijktest op de geïsoleerde HAOS-omgeving (CONN-0007) — nog niet
  uitgevoerd op het moment van schrijven.
