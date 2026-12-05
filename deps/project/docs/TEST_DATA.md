# Parlamentná ukážka

Príkaz `make demo` vytvorí päť strán so 150 kandidátmi na listine
a desať testovacích voličov. V izolovanom stave odovzdá dva hlasy,
uzavrie voľby a overí súčty strán, preferencie aj mandáty. Po skončení
odstráni dočasnú sadu. Podmienky zostavenia uvádza [inštalácia](INSTALLATION.md).

Pre ručné hlasovanie vytvoríme trvalejšiu lokálnu sadu:

```bash
demo=test-data/parliamentary-local
./build/vote-setup "$demo/artifacts" 10 parliament
bash deps/project/scripts/build_protocol.sh "$demo/artifacts"
./build/vote-setup finalize "$demo/artifacts"
bash deps/project/scripts/generate_dev_certs.sh "$demo/tls"
```

Tri autority spustíme podľa [prevádzkového návodu](USAGE.md) s artefaktmi
a certifikátmi z tejto sady. Potom pripravíme hlas pre tretiu stranu
s preferenciami pre kandidátov 1, 4 a 150. Čísla strán aj kandidátov
v argumentoch začínajú od nuly:

```bash
a="$demo/artifacts"
./build/vote-client "$a" create voter-001 \
  "$a/private/voters/voter-001.sk" --parliament 2 0,3,149 "$demo/ballot.json"
./build/vote-client "$a" cast "$demo/tls/ca.pem" \
  "$demo/ballot.json" "$demo/receipt.json"
./build/vote-client "$a" finish "$demo/tls/ca.pem" \
  "$a/private/authority.sk" "$demo/result.json"
./build/vote-client "$a" verify "$demo/result.json" "$demo/receipt.json"
```

Každý hlas môže obsahovať jednu stranu a najviac štyroch kandidátov
z jej listiny. Príkaz `verify` kontroluje výsledok aj zahrnutie hlasu
podľa predloženého potvrdenia. Súkromné kľúče uchovávame lokálne.
