# Connect-To add-on

Zelfstandige WireGuard-client voor Home Assistant OS. De add-on verbindt
uitsluitend met de eigen Connect-To-server en gebruikt geen Hermes, NorthNets,
Tailscale of Nabu Casa.

## Ondersteuning
- `aarch64` (Raspberry Pi 64-bit)
- `amd64` (x86-64)

## Installatie
1. Voeg deze repository toe in **Instellingen → Apps en add-ons → Repositories**.
2. Installeer **Connect-To**.
3. Vul `endpoint`, `server_public_key` en de eenmalige `activation_code` in.
4. Start de add-on. De activatiecode wordt één keer gebruikt; de eigen
   privésleutel blijft uitsluitend in `/data` van de add-on.

## Beperkingen
- Geen hostnetwerk, geen privileged mode, geen ingress, geen open poorten.
- Alleen lokaal health-endpoint op `127.0.0.1:8080`.
- Configuratie en sleutels staan uitsluitend in `/data`.
- Update met behoud van `/data`; rollback door vorige image-versie opnieuw te
  installeren of de add-on-backup te herstellen.
