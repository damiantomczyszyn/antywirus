# Granice bezpieczeństwa

## Po co w repozytorium z antywirusem leży „złośliwy” kod

Antywirusa nie da się rozwijać bez celu do strzelania. Branża rozwiązuje to od
dawna tak samo: **nieszkodliwą próbką testową**. Najbardziej znana to
[EICAR](https://www.eicar.org/download-anti-malware-testfile/), 68 znaków, które
każdy skaner uznaje za zagrożenie, a które nic nie robią. Podobnie działa Atomic
Red Team: odtwarza *technikę*, żeby dało się sprawdzić obronę.

`malware-sim/` to dokładnie to: **generator sygnałów, nie skutków**.

## Czego symulator nie robi

Te ograniczenia wymusza kod w `malware-sim/simulator/safety.py`, a nie dobre
intencje:

| nie robi | jak to jest zapewnione |
|---|---|
| nie niszczy danych użytkownika | rusza wyłącznie pliki, które sam utworzył w piaskownicy i zapisał w rejestrze |
| nie utrwala się w systemie | „autostart” to katalog `fake-autostart/` w piaskownicy, a „rejestr” to plik JSON; prawdziwych miejsc nikt nie otwiera do zapisu |
| nie szyfruje nieodwracalnie | to XOR z kluczem leżącym obok; `restore` sprawdza sumę kontrolną każdego pliku |
| nie łączy się z internetem | tylko pętla zwrotna (`127.0.0.1`): łączy się z adresem, który sprawdził, bez przekierowań i bez serwerów proxy, i tylko z własną atrapą serwera. Jeśli na tym porcie słucha ktoś inny, choćby tunel do innego komputera, usłyszy najwyżej pytanie, kim jest |
| nie podnosi uprawnień i nie wstrzykuje się w procesy | nie ma takiego kodu |
| nie ukrywa się i nie przeszkadza antywirusowi | ma być **łatwy** do wykrycia, bo po to istnieje |
| nie rozprzestrzenia się | „rozsiewanie” to kopie plików tekstowych w podkatalogach piaskownicy |

## Co uruchamia

Scenariusz działa jako osobny program: symulator zapisuje w piaskownicy krótki
skrypt `atrapa_<scenariusz>.py`, który przedstawia się w pierwszych wierszach
i tylko wywołuje symulator. Dzięki temu antywirus może tę atrapę wstrzymać,
zakończyć i zabrać do kwarantanny, nie ruszając źródeł. Innych plików symulator
nigdy nie uruchamia. Python startuje przy tym w trybie odizolowanym (`-I`), więc
nie wczyta też modułu, który ktoś położyłby obok skryptu.

## Jak wymuszona jest piaskownica

1. To katalog, który symulator sam utworzył i oznaczył plikiem
   `.aegis-sim-sandbox`. Istniejącego, niepustego katalogu bez znacznika nie
   przejmie. Odmawia też, gdy katalog należy do innego użytkownika albo inni mogą
   w nim zapisywać; nowe piaskownice są dostępne tylko dla właściciela.
2. Bezwarunkowo odmawia dla `/`, katalogu domowego, repozytorium i ich
   nadkatalogów, katalogów systemowych oraz wszystkiego poza katalogiem
   tymczasowym (albo wskazanym w `AEGIS_SIM_SANDBOX_ROOT`).
3. **Każdy** zapis przechodzi przez jeden pomocnik, który ponownie sprawdza, czy
   cel leży w piaskownicy. Dowiązania symboliczne i twarde prowadzące na
   zewnątrz są odrzucane.
4. **Cudzego pliku nie nadpisze.** Jeśli w piaskownicy leży coś, czego symulator
   nie utworzył, odmawia. `clean` usuwa tylko własne pliki, a resztę zostawia
   i wymienia. Poza piaskownicą może powstać najwyżej dziennik serwera-atrapy,
   jeśli sam wskażesz mu plik (`sink --log`); do cudzego nic nie dopisze.
5. **Można go zabić w dowolnej chwili.** Antywirus właśnie to robi. Rejestr
   plików jest zapisywany *przed* utworzeniem każdego z nich, a klucz i lista
   dokumentów przed pierwszym „zaszyfrowaniem”, więc `restore` i `clean` działają
   po przerwaniu w każdym momencie. Nowa wersja klucza, rejestru i raportu
   zastępuje starą w jednym kroku: ani przerwany zapis, ani pełny dysk ich nie
   zniszczy.
6. **Jeden program naraz.** Dopóki atrapa istnieje, także wstrzymana przez
   antywirusa, `run`, `prepare` i `clean` odmawiają; `restore` działa. Gdyby ktoś
   mimo to usunął piaskownicę ręcznie, wznowiona atrapa niczego już nie zapisze.
7. Obowiązuje limit 2000 plików i 32 MiB na przebieg. Można go tylko obniżyć.
8. Uruchomienie wymaga zgody (`--confirm` albo odpowiedzi w terminalu),
   a `--dry-run` nie ma nawet możliwości zapisu.

## Uruchamianie

**Nie uruchamiaj symulatora na maszynie produkcyjnej.** Nic nie zepsuje, ale
zainstalowany antywirus zareaguje na pliki EICAR, i słusznie. Właściwe miejsce
to maszyna wirtualna, kontener albo osobne konto testowe.

Jeśli Twój systemowy antywirus skasuje pliki z piaskownicy, to znaczy, że działa.

## Odpowiedzialność

Kod jest materiałem do nauki wykrywania. Używaj go na własnym sprzęcie albo tam,
gdzie masz na to pisemną zgodę.
