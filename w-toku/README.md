# W toku

Ten folder jest tymczasowy i zniknie, gdy lista się skończy.

## Stan z 27 grudnia 2026

Praca jest wstrzymana. Poprawki do 32 usterek z listy niżej są już na tej gałęzi, poza jednym kawałkiem usterki 2:
po zmianie nazwy folderu Aegis sprawdza od nowa wszystkie pliki w nim. Ta poprawka jest w pierwszej łatce z `foldery/`.
Kolumna „stan” w tabeli pochodzi z 25 grudnia, a łatki `niedokonczone-*.patch` zastąpiły późniejsze zmiany.

**Gotowe, ale niescalone.** To commity, które powstały po ostatnim scaleniu. Każdy zestaw pasuje do commita, od którego
zaczęła się praca, a ten jest w historii tej gałęzi:

| folder | commity | pasuje do | co jest w środku |
|---|---|---|---|
| `tresc/` | 3 | `9c2b6fe` | ostrzeżenie, gdy wszystko, co usunięto, trafiło do jednego zaszyfrowanego pliku, i dokładniejsze sprawdzanie PDF |
| `foldery/` | 30 | `10a0c3c` | zmiana nazwy folderu bez sprawdzania plików od nowa; ataki w trakcie rozpakowywania dużych archiwów, przy spóźnionych powiadomieniach i wśród dziesiątek tysięcy folderów; dokumenty tylko przeniesione nie liczą się za usunięte; szybkie wyłączanie ochrony |

```bash
git worktree add -b tresc ../tresc 9c2b6fe && git -C ../tresc am "$PWD"/w-toku/tresc/*.patch
```

```bash
git worktree add -b foldery ../foldery 10a0c3c && git -C ../foldery am "$PWD"/w-toku/foldery/*.patch
```

Kolejność scalania:

1. `git merge tresc` przechodzi bez konfliktów.
2. `git merge foldery` zatrzymuje się na konfliktach w `watcher.py` i dwóch plikach z testami.
3. `python3 w-toku/foldery/rozwiaz.py .` rozwiązuje je według ustaleń autora. Jeśli znajdzie coś, czego się nie spodziewa,
   niczego nie zmienia.
4. Testy, a po nich `git add -A` i `git commit`.

W obu folderach jest `raport.json` autora zmian (po angielsku): na co uważać przy scalaniu (`merge_notes`), wyniki testów
(`suites`) i usterki zauważone po drodze, których nikt jeszcze nie naprawił (`further_defects`). Dwie z nich odtwarzają
`fat_pamiec.py` i `status_obok.sh` z `foldery/`. Autor `foldery/` podaje, że na próbnie połączonym kodzie testy
antywirusa przeszły. Nikt tego jeszcze nie powtórzył, a testów symulatora na tym kodzie nie było.

**Czego jeszcze nie zrobiono**

* scalenie obu zestawów łatek i wszystkie testy na gotowym kodzie (3.13, 3.12 z oknem, samo 3.10),
* końcowy przegląd wszystkich 32 usterek na gotowym kodzie,
* usterki zauważone po drodze: te z obu raportów, a do tego ostrzeżenie o programie innego użytkownika uruchomionym
  z `/tmp`, z którym nie da się nic zrobić,
* przeniesienie zmian na gałęzie `claude/antivirus` i `claude/malware-simulator`, które mają starszy stan,
* nowe zrzuty ekranu w `docs/img`,
* usunięcie tego folderu.

## Stan z 25 grudnia 2026

Ostatni przegląd potwierdził 48 usterek, każdą z odtwarzalnym przykładem. 16 z nich jest naprawionych, a 32 zostało. Opisy niżej są
słowami osób, które je znalazły (po angielsku); ścieżki do ich skryptów w `/tmp` mogą już nie istnieć.

Pliki `niedokonczone-*.patch` to rozpoczęte, nieprzetestowane zmiany. Pasują do gałęzi sprzed połączenia
(`06cfaa4` i poprawki z tej samej dziedziny), więc trzeba je nanieść ręcznie: `git apply --3way`.

| | dziedzina | waga | usterka | stan |
|---|---|---|---|---|
| 1 | śledztwo | krytyczna | A script named like a system program (pipewire, systemd, make, code ...) is seen ruining documents and is never stopped | nie zaczęte |
| 2 | straty | krytyczna | While Aegis scans harmless files it does not look at behaviour: renaming a folder with 20 Word files lets an attack destroy everything | sprawdzanie idzie już osobnym torem; zostaje kolejność i przepełnienie kolejki przy tysiącach nowych plików |
| 3 | baza wirusów | poważna | An update deletes whole lists because the updating process goes by old or default settings: URLhaus, switched on in the window, is erased by a running `aegis realtime` | nie zaczęte |
| 4 | okno i terminal | poważna | Without `watchdog` only the first 50,000 files are guarded: Dokumenty can be entirely unprotected while the window says CHRONIONY | nie zaczęte |
| 5 | śledztwo | poważna | The window and `aegis realtime` running together keep setting the attacker free | nie zaczęte |
| 6 | śledztwo | poważna | „Zakończ” often leaves the attacker's file on the disk without a word, and can kill an unrelated script of the same name | nie zaczęte |
| 7 | śledztwo | poważna | After an attack that is over quickly the window says „Chroniony” and nobody names the program | najpewniej naprawione razem z „okno 3”, do sprawdzenia |
| 8 | śledztwo | poważna | Foreign code run by an installed program (setup.py under the system's pip, tests under pytest) is above suspicion | nie zaczęte |
| 9 | śledztwo | poważna | An attacker that cannot be looked into (chmod 111 is enough) gets everything, and a bystander is convicted for it | nie zaczęte |
| 10 | śledztwo | poważna | Aegis suspends the program that serves a user-space drive and then hangs on that drive itself: all stay frozen, protection is dead | nie zaczęte |
| 11 | straty | poważna | Innocent backup program stopped and found guilty because the user deletes three old files; everyday copying plus tidying up is announced as encryption | nie zaczęte |
| 12 | straty | poważna | A protected folder that is a symbolic link is not watched: every download goes unscanned while protection says it is on | nie zaczęte |
| 13 | straty | poważna | Folders that turn up later are silently unguarded: USB sticks mounted below a protected folder, folders moved in (Ubuntu's own watchdog), new folders once the inotify limit is reached | nie zaczęte |
| 14 | straty | poważna | All documents can be destroyed without a word: made unreadable afterwards, three fake header bytes, the same text in every file, base85, or written through a hard link | nie zaczęte |
| 15 | baza wirusów | średnia | One date stands for all sources: a success of any of them says 'Chroniony' and puts off the update of all others, even if they have failed for a month | nie zaczęte |
| 16 | baza wirusów | średnia | Whoever enters the abuse.ch key as the README advises gets nothing from it: the three sources stay switched off and nobody says so | nie zaczęte |
| 17 | baza wirusów | średnia | Listed addresses are not looked for in Python, Perl, PHP and .desktop files without '#!': the same downloader is a threat as .sh or .js and 'Obiekty czyste' as .py or as setup.py in a package | nie zaczęte |
| 18 | okno i terminal | średnia | "Zakończ od razu": the question does not say that the program ends by itself in a minute, and stays on the screen afterwards | zaczęte: niedokonczone-okno.patch |
| 19 | okno i terminal | średnia | Protection of one folder in a terminal makes the window and `aegis status` say CHRONIONY for everything | być może zaczęte: niedokonczone-okno.patch |
| 20 | okno i terminal | średnia | "Nieobsłużone zagrożenia: 1. Przenieś je do kwarantanny lub usuń." - the window neither names the file nor shows it anywhere | nie zaczęte |
| 21 | pliki i kwarantanna | średnia | Files above 64 MB are not checked: the terminal calls the folder clean, running protection says nothing | część ochrony zrobiona (wpisy w Dzienniku), brakuje terminala |
| 22 | śledztwo | średnia | Innocent jobs in a terminal come to harm: killed along with the shell, or stopped for good after being let go | nie zaczęte |
| 23 | straty | średnia | Programs that keep their own data encrypted under an ordinary extension are taken for ransomware when they save it | nie zaczęte |
| 24 | straty | średnia | A file that is still being written counts as destroyed after 0.3 s without a write: a downloader refreshing existing files is stopped and leaves them truncated | nie zaczęte |
| 25 | straty | średnia | Photos, Word files and PDFs larger than 64 KB: noise after the first 64 KB, or only in the middle, goes unnoticed although the documentation says it is checked | nie zaczęte |
| 26 | symulator i dokumentacja | średnia | The test commands printed in README.md fail on an ordinary computer | test symulatora poprawiony, dwa testy antywirusa jeszcze nie |
| 27 | baza wirusów | drobna | The filter for incoming rows accepts numbers that half the world connects to (8.8.8.8, 1.1.1.1), and patterns that can never match are reported as imported | być może zaczęte: niedokonczone-baza.patch |
| 28 | baza wirusów | drobna | One damaged page costs all hashes collected from MalwareBazaar and the user's own list, although every row could still be read; the message promises the opposite, and a job with --json tells nobody | być może zaczęte: niedokonczone-baza.patch |
| 29 | okno i terminal | drobna | Smaller statements in the window, terminal and README that are untrue, missing or wrong Polish | nie zaczęte |
| 30 | pliki i kwarantanna | drobna | A restored file loses its access list, and the group may read and write what was closed to it | zaczęte: niedokonczone-pliki.patch |
| 31 | symulator i dokumentacja | drobna | The demonstration in README.md cannot be typed as printed: 4 of its 7 commands fail with 'No such file or directory' | zaczęte: niedokonczone-symulator.patch |
| 32 | symulator i dokumentacja | drobna | Small wrong statements in documents, terminal and docstrings, and a pip installation that cannot work (collected) | punkty 3–11 zrobione; 1 (zera w `aegis status`) i 2 (`pip install`) nie |

## 1. A script named like a system program (pipewire, systemd, make, code ...) is seen ruining documents and is never stopped

*śledztwo 1, krytyczna; 18 of 18 runs with such a name: 0 of 200 documents left; the control was stopped 3 of 3 times*

The same script saved as `aktualizacja` is stopped after 0.4 s and 171 of 200 documents survive. Saved as `pipewire`, `systemd`, `explorer`, `sshd`, `make`, `git` or `code` (first line `#!/usr/bin/python3` or `#!/bin/bash`, started as ./pipewire) it encrypts all 200. For the desktop names Aegis knows exactly who it is and refuses: `[!] PID 31162: odmowa: pipewire jest procesem chronionym systemowo`. For the build tools there is one line, `Behawior: Szyfrowanie plików w miejscu (PID ..., make)`, and no reaction at all. `aegis suspended list` says `Żaden program nie czeka na decyzję`. A bash script of any name gets the same with one line: `printf systemd > /proc/$$/comm`. Posing as a system process is a standard trick of Linux malware.

**Przyczyna:** antivirus/aegis/realtime/responder.py:1329 (_is_protected) and antivirus/aegis/realtime/behavior.py:1866-1870 (_allowlisted) look at where the executable lies. The kernel gives a script started by its own name that file's name, but its executable is the interpreter, /usr/bin/python3 or /usr/bin/bash, which always counts as installed. In _allowlisted that silences the bulk rule, so the score stays at `średni` and nothing is done.

**Propozycja:** Judge by programs.program_of(): a name on either list only counts if the program itself, i.e. the script when an interpreter is running, is a system file. Tried in a copy (`is_system_file(program_of(info) or "")` in the first place, `not an interpreter` in the second): all five names tried were stopped, 171-172 of 200 documents left.

## 2. While Aegis scans harmless files it does not look at behaviour: renaming a folder with 20 Word files lets an attack destroy everything

*straty 1, krytyczna; 4 of 4 with watchdog 7.1.1, 1 of 1 with 3.0.0, plus 1 of 1 with 100 files and the attack 8 s later. Controls stopped 4 of 4. Harness: all 7 watchdog runs with 20 or more docx ended with 0 survivors; with polling (bare standard library) 36 and 0 survived.*

The user renames or copies a folder with a few Word files, unpacks an archive or downloads one larger zip. For seconds up to minutes afterwards nobody watches for destruction. With the real `aegis realtime`, a folder with 20 .docx files (36 KB each) was renamed and one second later a script encrypted 200 other documents, one every 10 ms: '20 dokumentow Word ...: ocalalo 0 z 200, atak skonczyl prace, nikt go nie zatrzymal'. Control without the rename: 'ocalalo 167 z 200, wstrzymany po 0.4 s'.

More measurements with my harness (the same controller the window uses, 297 victims, about 260 survive normally):
- 10 docx renamed: 115 survive.
- 100 docx renamed, attack 5 s later: 0. 100 docx copied, attack 10 s later: 0.
- 1,000 small files unpacked just before: 138. 2,000: 8 and 0. 3,000: 0.
- 20,000 files unpacked: 0 even 8 s later, 142 after 15 s, 95 after 25 s.
- One 3.4 MB zip with 2,000 members copied in: 49 and 75. One 22.8 MB zip with 5,000 members: 0, also 6 s later.

README says 'zwykle 15-40, a w najgorszych okolo 70' files are lost. Side effect: a bystander suspended on trial stands still for 11-12 s instead of 1.7 s while 60 docx are being scanned. ARCHITECTURE.md promises 'zwykle ponizej pol sekundy, a w bardzo zawilych przypadkach kilka sekund'.

**Przyczyna:** antivirus/aegis/realtime/watcher.py, drain_once() 940-950: after each batch of 64 changes every file of the batch is scanned in the same thread (949) before the next batch is examined. The scanner needs about 230 ms for one ordinary .docx, 33 ms for a .pptx, up to 47 ms for a photo or PNG (praca/czas_skanu.py), so one batch can take 15 s.

Secondly, _take_ready() 1042 takes up to 2,048 waiting changes in order of arrival, so changes to existing documents wait behind thousands of new files.

Thirdly, submit() 836-845 drops whatever arrives once the queue is full, including changes to documents, into the slow catch-up list.

A pure rename of a folder has every unchanged file scanned again.

**Propozycja:** Scan in a thread and queue of its own, or at least look for pending changes with item.document before every single scan and put them first in _take_ready(). Never drop a change to an existing document in favour of a new file: separate queue, or evict a new one. Do not rescan files that only got a new path (same inode, size, mtime).

The first two parts are tried in zgloszenia/proba_dokumenty_najpierw_i_dowiazanie.patch: survivors rose from 0 to 273-289 of 297 in the docx cases and to 240 after 3,000 unpacked files. With 20,000 files and the attack 3 s later it was still 0, because of the full queue.

## 3. An update deletes whole lists because the updating process goes by old or default settings: URLhaus, switched on in the window, is erased by a running `aegis realtime`

*baza wirusów 2, poważna; a) 4 of 4 plus once in real time; b) 4 of 4; c) 4 of 4; d) 3 of 3*

Seen with the real programs and no clock tricks. `aegis realtime` was running when the user entered the key and switched URLhaus on in the window, which loaded 90,000 indicators. At its next due update `aegis realtime` printed "Zrodlo URLhaus jest wylaczone. Usuniete wskazniki, ktorych nie podaje nikt inny: 90000", and they were gone. The window then says "jeszcze nie pobrane, 0" but does not update by itself, because the other process has just done so.
Other forms of the same fault:
- A list switched off in the window because of false alarms comes back the next day (feodo_aggressive, 7607 addresses).
- If the key was entered after `aegis realtime` started, that process uses up the daily update. URLhaus is never refreshed, and the window claims that it "wymaga klucza" although the key is there.
- One comma too many in config.json is enough: the next `aegis update` goes by the default settings and deletes all 90,000. The warning mentions trusted files, exclusions and folders, not lists.
Whoever works in the terminal can only switch a source on by editing config.json, so both cases concern them most.

**Przyczyna:** antivirus/aegis/intel/feeds.py:1640-1665, _drop_what_is_off(), called at the start of every ordinary update (line 1396). It deletes whatever self.config.feeds_enabled does not contain. That is this process's copy from when it was started: Config.refresh() (config.py:434-462) only takes over DECISIONS = trusted_files and excluded_paths. After an unreadable config.json it is simply the default list. feed_api_keys is outdated in the same way.

**Propozycja:** Let Config.refresh() also take over feeds_enabled, feed_api_keys, auto_update_on_start and update_interval_hours, and call it in update_if_due() and at the start of IntelUpdater.update(). Delete a list only if the settings file has just been read successfully and says that it is off, never on the strength of defaults (config.notice set).

## 4. Without `watchdog` only the first 50,000 files are guarded: Dokumenty can be entirely unprotected while the window says CHRONIONY

*okno i terminal 1, poważna; 3 of 3 (once in the real window, twice by script); both controls protect as they should. The fallback for "/" with python3.12: 3 of 3.*

The README says of the installation without extra packages: "Więcej nie trzeba". Protection then works by polling, and polling stops looking after 50,000 files, folder by folder in the order of the list. With 51,000 files in ~/Pobrane, the folders ~/Pulpit and ~/Dokumenty were not guarded at all. An attack destroyed 60 of 60 documents in 6 s, and test viruses put into Dokumenty and onto Pulpit stayed there. The window showed green "CHRONIONY - Wszystkie moduły ochrony działają poprawnie", the tab listed all folders as guarded, and `aegis status` said the same with exit code 0.
The only sign is a line in the Dziennik, "Przerwano przeglądanie po 50000 plikach - zawęź listę obserwowanych katalogów". It is repeated every second or two, so it also pushes everything else out of the log.
It also happens WITH watchdog when that gives up. With python3.12 and the system's python3-watchdog (the packages the README recommends for Ubuntu 24.04), guarding "/" gives "Backend watchdog niedostępny ([Errno 2] No such file or directory); przechodzę na odpytywanie" and then the same limit. Screenshots: /tmp/weryfikacja/okno/zdjecia/N1.png and N2.png.

**Przyczyna:** antivirus/aegis/realtime/watcher.py:134 `_MAX_WALK_FILES = 50_000`; `_walk()` (1581-1594) breaks off there and `_poll_filesystem()` (1497) hands it the folders one after the other, so the later ones are never reached. `status()` (458 ff.) does not report it, so `dashboard()` in gui/controller.py (2275-2304) has nothing to warn about.

**Propozycja:** Drop the limit for the guarded folders, or raise it far above what people have. If one stays: share it between the folders, report what is not covered in `status()`, show it on the dashboard and in `aegis status` like a missing folder (never green), and log it once instead of at every look round. Say in the README what is lost without watchdog.

## 5. The window and `aegis realtime` running together keep setting the attacker free

*śledztwo 2, poważna; 7 of 11 with this script; 4 of 6, 3 of 8 and 3 of 6 in earlier variants. With one Aegis 0 of 10. The version before the change (commit 8d6494f, i.e. 010a572^): 0 of 8 with two.*

Attack: a shell loop with openssl, next to a busy innocent program. With one Aegis the attacker was stopped for good every time, with at least 224 of 300 documents left. With the window and `aegis realtime` both on, he was let go up to four times in 7 of 11 runs. On average 154 of 300 documents were left, and once none, with nobody found guilty at all. In one run the window said `PID 8989: wznowiono mv: bardziej podejrzany jest aktualizacja.sh`, and the terminal then `PID 8818: wznowiono aktualizacja.sh: za niszczeniem plików stał inny program`; next time it was the other way round. Two protections protect less than one.

**Przyczyna:** antivirus/aegis/realtime/trial.py:281-285 (_standing_still): a record that has disappeared from the shared list, and that the user has not vouched for, is taken to have ended, and ending counts as `that was the culprit` (_found_at). review() (trial.py:417-420) then lets everybody else go, including the real one. In fact the other Aegis had merely released a companion (mv, openssl, a neighbour). Since everybody stopped along with a suspect now has a record of his own, such releases are common.

**Propozycja:** Only the Aegis that examines somebody (record.examiner) should draw conclusions about him: leave records for which is_examined_elsewhere() is true out of `gone` in _standing_still() and out of `held` in review(), and count their disappearance as a release. Tried in a copy: he was let go in 0 of 11 runs, 254 of 300 documents left on average. test_two_that_see_the_same_do_not_convict_two then fails, because it only lets the other Aegis review.

## 6. „Zakończ” often leaves the attacker's file on the disk without a word, and can kill an unrelated script of the same name

*śledztwo 3, poważna; each of the seven cases 2 of 2 with this script; all but find -exec also in an earlier variant*

The README says `suspended end PID` `kończy program i zabiera jego plik do kwarantanny`. That fails in two ways.
(1) A script started as people do in a terminal (`cd Pobrane; ./start.sh`, `python3 aktualizacja.py`) that then changes its own folder (`cd "$HOME"`, os.chdir): the list shows only the command, the answer is just `PID 26893: zakończono 3 z 3 procesów`, the list is empty and the file is still in Pobrane. Worse, the user's own server, another ./start.sh from another folder that had also gone to $HOME, was taken for the same program, stopped, found guilty and killed.
(2) The damage is done by a tool of the attacker's own. After a loop (aktualizacja.sh + szyfruj.py) only the loop is put away. With `xargs` or `find -exec` nothing is put away, and the user only reads that /usr/bin/xargs is to blame. With nadzorca.py, which keeps restarting zly.py, the supervisor goes into quarantine and the encryptor stays.
Nowhere is it said that something was left.

**Przyczyna:** (1) antivirus/aegis/realtime/programs.py:177: a relative name is looked up in info.cwd, which is where the process is now, not where it was started. program_of() is then None, so _quarantine_program() returns nothing (responder.py:1214). identity_of() becomes interpreter + present folder + name, the same for every ./start.sh that has gone to the same folder.
(2) responder.py:1220: record.copies does contain szyfruj.py or zly.py, but anything whose content differs from the main program is dropped silently; without a main program (xargs, find, a shell) nothing is considered at all.

**Propozycja:** (1) Take the folder from PWD in /proc/PID/environ, which keeps the value from the start (bash also has the script open as fd 255). Tried in a copy: all three cases were put away and the innocent server survived. If the file still cannot be found, say so, and do not use the bare name as an identity.
(2) Put away, or at least name, the user's own files that ran as part of the culprit: those in record.copies, and the script that started find or xargs.

## 7. After an attack that is over quickly the window says „Chroniony” and nobody names the program

*śledztwo 4, poważna; 36 documents: window green 7 of 7, exit code 0 in 3 of 3. 40-300 documents without pauses: green in 8 of 15, otherwise `Ktoś niszczy pliki`. The program was never on the list when the attack had ended before it could be suspended. The old version turned red in 2 of 2.*

36 documents with 5 ms between them are all gone after 0.27 s, before Aegis can react; that much is unavoidable. Afterwards the window goes on showing `Chroniony - Wszystkie moduły ochrony działają poprawnie`. `aegis suspended list` says `Żaden program nie czeka na decyzję`. `aegis realtime` ends with exit code 0, which the README calls `czysto`. The only traces are log lines with a PID and `python3`, then `PID 29200: proces o PID 29200 nie istnieje`. No path is given, although the script is still on the disk ready to be started again. With 100-300 documents and no pauses (0.1-0.3 s) it is either the same or `Ktoś niszczy pliki ..., ale nie udało się ustalić, który to program`. In the real window, with 120 documents lost, the start page shows `Wykryte zagrożenia 0` and mentions only the virus database: /tmp/weryfikacja/sledztwo/tmp/okno-po-12s.png. Folders of ordinary size are encrypted that fast, so many users would meet an attack like this.

**Przyczyna:** antivirus/aegis/gui/controller.py:1680-1684: since commit 51fc40a _live_verdicts() leaves out every program that no longer runs. It was meant to stop the window saying that an ended program is running; before it the window said `Zagrożenie | Działa niebezpieczny program python3 (PID 9008)`. Besides, responder.py:516-524 refuses to suspend a process that has ended without putting it on the list of those left behind, which only holds programs suspended in time. cli.py:665 counts threats and waiting programs, not lost documents.

**Propozycja:** Put a program that has lost documents against it and has already ended on the list too (`już nie działa, został plik`, with the files it destroyed), and keep the status red until the user has seen it. Count lost documents in the summary and the exit code of `aegis realtime`.

## 8. Foreign code run by an installed program (setup.py under the system's pip, tests under pytest) is above suspicion

*śledztwo 5, poważna; pip 3 of 3 and pytest 3 of 3 with everything lost; both controls stopped every time*

Installing a package whose setup.py encrypts documents with the system's pip: all 200 are lost over several seconds with protection on, and Aegis says `nie udało się ustalić, który proces to robi - nie ma czego zatrzymać, tylko zgłoszenie`. The same with the `pytest` command and a test file. The very same code run by `python3 -m pytest`, or by pip from a virtual environment, is stopped with 171-172 of 200 left. If somebody innocent is busy nearby, he can be blamed instead: with 30 documents a photo converter was found guilty in 2 of 3 runs. Malicious packages are a common way to reach programmers on Linux.

**Przyczyna:** antivirus/aegis/realtime/programs.py:84-97 (could_ruin_files): a script below /usr counts as installed and is not among _TOOLS, so attribution.py:564-568 puts its process above suspicion. But pip (.../pyproject_hooks/_in_process/_in_process.py) and pytest exist to run what others have written, inside their own process.

**Propozycja:** Treat scripts run by an interpreter as able to ruin files wherever they lie; the trial is there to protect the innocent ones. Tried in a copy (`or program != info.exe` in could_ruin_files): pip and pytest were both stopped, 171-172 of 200 documents left. They are system files, so ending them does not put them into quarantine.

## 9. An attacker that cannot be looked into (chmod 111 is enough) gets everything, and a bystander is convicted for it

*śledztwo 6, poważna; chmod 111: 4 of 4; prctl: 5 of 5; bystander found guilty 4 of 4; ended and put away with kill_process 1 of 1*

An ordinary compiled program is stopped with 171-172 of 200 documents left. After `chmod 111` on its file, or for a script with one extra line (prctl PR_SET_DUMPABLE 0), all 200 are encrypted: `nie udało się ustalić, który proces to robi`. If an innocent program is busy next to it and the folder is small (30 documents, 0.7 s), that one is found guilty: `konwersja.py: 30 dokumentów zamienionych w szum`. With behavior_action `kill_process` it was ended after a minute and its file put into quarantine, while the real attacker's file stayed.

**Przyczyna:** antivirus/aegis/realtime/attribution.py:866-868 and 766-768: PermissionError on /proc/PID/io is taken to mean somebody else's process, which is then left out of all reckoning. Yet /proc/PID/status (with the Uid), stat and cmdline of such a process stay readable, and SIGSTOP works on it; I checked. The bystander: he is the only one whose numbers fit, the attack ends just when he is suspended, and _became_quiet_with() in trial.py takes that for cause and effect. In a small folder an attack lasts about as long as our reaction, so this is no rare coincidence.

**Propozycja:** Treat a process that has our own Uid but cannot be read as a suspect who cannot be measured, like those from _ever_changing(), and let the trial decide. While such a process is running, do not convict anybody else on quiet alone.

## 10. Aegis suspends the program that serves a user-space drive and then hangs on that drive itself: all stay frozen, protection is dead

*śledztwo 7, poważna; 9 of 17 (4 of 5, 2 of 5, 2 of 5, 1 of 2)*

The guarded folder is a drive served by a program of the user, as with `rclone mount` or Cryptomator. That program writes just what the attacker writes, so both are suspended. A moment later Aegis wants to look at a file there and waits for the program it has just stopped. Nobody is released any more. The window goes on saying `Sprawdzam, który program niszczy pliki — podejrzane na chwilę stoją`, the list says `sprawdzany`, and a plain `ls` of the folder hangs. The thread that watches files is stuck, so further attacks would not be handled. Switching protection off helped after 5 s but also let the attacker go: 0 of 160 documents left.

**Przyczyna:** antivirus/aegis/realtime/attribution.py lets the drive's program become a suspect, and programs.py:62-64 even lists rclone, cryptomator and veracrypt as possible culprits. The thread that would let it go is the one that reads the files. Its stack while hanging: watcher.py:1129 _examine -> config.py:359 is_internal -> Path.resolve -> lstat on the drive.

**Propozycja:** A process that has /dev/fuse open writes what others tell it to: put it above suspicion, and leave it out when a whole tree is frozen. The first part, tried in a copy: 0 of 7 runs hung.

## 11. Innocent backup program stopped and found guilty because the user deletes three old files; everyday copying plus tidying up is announced as encryption

*straty 2, poważna; (a) 4 of 4 suspended, found guilty in all 3 runs whose full output I printed; control 1 of 1 clean; also 2 of 2 in my harness. (b) gpg 3 of 3, git 2 of 3 plus once in the harness. (c) 4 of 4.*

Any new file without a recognisable signature (.gpg, .dat, split archive parts, encrypted backup chunks) is paired with any document deleted within the next 10 minutes, whatever its name, size or folder.

(a) A backup program writes encrypted chunks into the protected folder and the user runs `rm` on three old notes. Aegis says: 'Szyfrowanie plikow w miejscu (PID 19328, python3) - 3 dokumenty zamienione w szum', suspends the backup, then 'to kopia_zapasowa.py: odkad stoi, pliki sa bezpieczne - czeka na decyzje: zakonczyc albo wznowic'. Nothing was encrypted. Whoever chooses 'zakoncz' kills the backup and has its file quarantined. The control without rm keeps working.

(b) Copying five .gpg backups from a stick and 3 s later deleting five old notes gives the alarm '3 dokumenty zamienione w szum'. So does an ordinary `git checkout dane && git rebase main` ('119 dokumentow zamienionych w szum', 85 points, high). Also seen once each with `zip -s 128k -r` followed by rm -r of the folder, tar|split plus rm -r, and pip install --upgrade --target.

(c) With 14 such files and 14 deletions an uninvolved script writing CSV files next to it was frozen for 1.7 s and then let go.

**Przyczyna:** behavior.py 748-767 _swapped(): one noise file counts for one document deleted later, with no relation required; noise is recorded at 1312, deletions at 1363.

attribution.py 1000-1003 puts a deletion down to whoever changed several files in the last 5 s ('the same piece of work'), so the user's rm becomes the backup's deed.

The trial's proof is circular: behavior.py 1040 _lost_in() counts every new file in state.noise as spoiled, so watcher.py 1318 reports each new chunk as harm, and 'quiet since it stands still' only shows that the backup stopped writing. Verified: without 'path in state.noise' in that line (zgloszenia/proba_nowy_szum_to_nie_szkoda.patch) the trial lets the backup go after 1.7 s.

**Propozycja:** Pair a deletion with a noise file only if they plausibly belong together. Best is size: let the register remember the size of each document, and require about the same, or 4/3 of it for base64. Add closeness in time and, for a verdict against a program, a deletion that was not merely attributed by the 5-second rule.

Report harm to the trial only for lost documents, i.e. when a pair is formed, not for each new noise file.

## 12. A protected folder that is a symbolic link is not watched: every download goes unscanned while protection says it is on

*straty 3, poważna; 4 of 4 (3 with watchdog 7.1.1, 1 with 3.0.0); also 2 of 2 with a simpler script and in both runs of my folder matrix*

Many people keep documents on another disk and have ~/Pobrane or ~/Dokumenty as a symbolic link. Aegis then says 'Ochrona w czasie rzeczywistym wlaczona' and lists the folder as guarded, but nothing that happens directly in it, or in subfolders created later, is noticed. EICAR saved into it stays there with 0 detected threats. Destroying documents lying directly in it goes unnoticed too (0 events). Only subfolders that existed at the start are watched.

Output: 'Pobrane (dowiazanie): a.com ZOSTAL; nowy/b.com ZOSTAL; stary/c.com zabrany'; an ordinary folder: all three 'zabrany'.

**Przyczyna:** watcher.py 592 and 742: observer.schedule(handler, root.path, recursive=True). watchdog adds IN_DONT_FOLLOW to its mask, so inotify watches the link itself and not the folder behind it (shown without Aegis: '/link' 0 events, '/link/' 2). _identity() and is_dir() do follow the link, so nothing looks wrong. Judging by the code the polling backend is not affected, as it uses scandir; I did not run that case.

**Propozycja:** Schedule os.path.join(root.path, "") - the trailing slash makes the kernel follow the link and the reported paths still fit. Tried in zgloszenia/proba_dokumenty_najpierw_i_dowiazanie.patch: all three files are taken away with watchdog 7.1.1 and with 3.0.0. Add a test with a linked root.

Related: a linked folder inside a protected one is not watched either (follow_symlinks is False), and I found no user-facing text that says so.

## 13. Folders that turn up later are silently unguarded: USB sticks mounted below a protected folder, folders moved in (Ubuntu's own watchdog), new folders once the inotify limit is reached

*straty 4, poważna; (a) 5 of 5 on both watchdog versions, also 3 mount variants on each version in the harness; polling notices them all. (b) 2 of 2 with 3.0.0, plus 1 with EICAR and 2 in the matrix; 2 of 2 fine with 7.1.1. (c) once on each version.*

(a) /media/jan is protected, then a stick is plugged in: a folder is created and the drive mounted on it. Nothing on the drive is ever noticed: EICAR stays, 6 documents overwritten with noise 'niezauwazone', 0 events. The same for a drive mounted on an empty subfolder of Dokumenty.

(b) With the packages README recommends for Ubuntu 24.04 (python3-watchdog 3.0.0), a folder moved in from elsewhere (mv, or drag and drop on the same partition) is looked at once on arrival and never again: a virus saved into it later stays, and destroying the documents in it goes unnoticed. With watchdog 7.1.1 this works.

(c) If the per-user limit of inotify watches, shared with editors and sync clients, is reached after the start, new folders stay unguarded. The user is not told; with 7.1.1 there is only an English line on stderr, with 3.0.0 nothing. At the start the same situation is handled by switching to polling.

**Przyczyna:** watcher.py 707-753 _check_roots() re-arms only the protected folders themselves; for everything below, Aegis relies on watchdog. A mount hides the folder whose inode is being watched and causes no event. watchdog 3.0.0 adds watches only for IN_CREATE (inotify_c.read_events has a TODO for folders moved in). On ENOSPC 7.1.1 only logs a warning, which Aegis does not see. requirements.txt allows watchdog>=3.0.0.

**Propozycja:** Do not trust notifications alone. Every few seconds compare mount points below the roots (/proc/self/mountinfo) and schedule or re-arm new ones, as _check_roots() does for roots. When a folder arrives (DirCreated/moved), re-arm if watchdog has not. Run the existing snapshot differ at a slow pace (say once a minute, within its CPU budget) next to watchdog: that would also cover changes through hard links and lost events. If something cannot be watched, say so in the window.

## 14. All documents can be destroyed without a word: made unreadable afterwards, three fake header bytes, the same text in every file, base85, or written through a hard link

*straty 5, poważna; each of the five variants 2 of 2 or more with watchdog 7.1.1 (chmod 3 of 3); chmod, naglowek, tekst and dowiazanie also 1 of 1 with 3.0.0; control stopped 2 of 2*

120 real Word, JPEG and text files are overwritten, one every 10 ms. In each of these variants 0 of 120 survive, the attack finishes, and Aegis says 'ani slowa':
- noise, then chmod 000 on the file;
- b'\xff\xd8\xff' followed by noise (in the harness also a gzip or 7z header);
- the same line of text in every file ('HACKED. NIE MA JUZ TWOICH PLIKOW.');
- noise as base85 (harness: also base32, spaced hex, a repeated 0xDEADBEEF, the same JPEG in every file as Shamoon did);
- noise written through a hard link lying outside the protected folder: not a single event, also after 15 s of quiet.

Control (plain noise): stopped, 80-85 of 120 survive. Also unnoticed: real `zip -P haslo -m`, which turns each document into an encrypted zip of its own (0 of 297 originals left), the way the Qlocker ransomware worked.

**Przyczyna:** watcher.py 1681-1688 _read_prefix() returns b'' for a file it may not read, and _judge() then answers 'no noise, nothing to say'.

filetypes.py 151-173: content_fits_name() accepts for every binary extension anything is_recognised() accepts - any signature of 2-3 bytes from the whole list, or any text - so a .docx that has become text or starts with three JPEG bytes still 'fits'; _jpeg_falls_apart() gives up without JFIF/Exif.

The content_hash computed in _examine() is not used to notice that many different documents have become identical.

Hard link: inotify reports a change only to the folder through which the file was opened. The polling backend does notice it (268 of 297 survived).

**Propozycja:** For files the register holds to be documents:
- unreadable right after being written to = lost;
- a binary type that has become text, or a signature of a different family (picture, office, archive), = lost, while tolerating other pictures for pictures and gz for web pages;
- do not accept bare 2-3 byte signatures without checking what follows;
- the same content_hash in several files that used to differ = lost.
For hard links run a slow comparison of size and time next to the notifications (see the previous finding).

## 15. One date stands for all sources: a success of any of them says 'Chroniony' and puts off the update of all others, even if they have failed for a month

*baza wirusów 3, średnia; a, b, c: 2 of 2 each (b also once from the terminal); d: 3 of 3*

a) `aegis update --feed feodo_aggressive` every day from cron, with the window open all the time: in 14 days the window made no update of its own. All four switched-on sources stayed at day 0 ("nieaktualne" in the tab), while the main page said "Chroniony. Wszystkie moduly ochrony dzialaja poprawnie. Ostatnia aktualizacja: dzis".
b) Nothing has ever been downloaded, and the user runs `aegis update --feed builtin` or "Aktualizuj wybrane" on the built-in row: "Baza wirusow nie byla jeszcze aktualizowana" disappears, the last update is "now", and there is no attempt for the next 23 h.
c) URLhaus answers 503 for a minute: the next attempt comes 24 h later.
d) abuse.ch refuses the key (403) from day 1 to day 30: three of six sources, 277,342 of 277,360 indicators, are a month old, and the main page still says "Chroniony, wszystkie moduly dzialaja poprawnie". Only the database tab and the log show the errors.

**Przyczyna:** antivirus/aegis/intel/feeds.py:1431-1437: update() sets the common _state["last_update"] as soon as any source other than builtin succeeds, or if only builtin was asked for, also by name. controller.py:2105-2122 (update_if_due) and 2289-2296 (dashboard) look at nothing but this date, although last_success is kept for every source.

**Propozycja:** In update_if_due(), choose the switched-on sources whose own last_success is older than the interval and update just those. Try failed ones again after an hour or so, as already happens when everything fails. An update by name should only count for that source. On the main page, warn when a switched-on source has failed or is older than twice the interval, naming it and the reason.

## 16. Whoever enters the abuse.ch key as the README advises gets nothing from it: the three sources stay switched off and nobody says so

*baza wirusów 4, średnia; 3 of 3 with the controller, 3 of 3 in the terminal, 1 of 1 in the real window*

The README says: "Warto zdobyc klucz... wpisuje sie raz, w zakladce Ustawienia albo w zmiennej AEGIS_ABUSE_CH_KEY, i dziala dla wszystkich trzech zrodel", and calls these sources "najcenniejsze".
In the window: key saved, "Ustawienia zapisane", "Aktualizuj baze" clicked. A week later there are still 23 indicators, with "Chroniony. Wszystkie moduly ochrony dzialaja poprawnie". The only trace is in the database tab, where "wylaczone, wymaga klucza" has become "wylaczone".
In the terminal: `AEGIS_ABUSE_CH_KEY=... aegis update` updates the three default sources with exit code 0 and says nothing about the others. There is no command to switch a source on, only `--feed` by name or editing config.json by hand.
Even after switching the sources on in the tab nothing is downloaded. They stay "jeszcze nie pobrane" until the next daily update (up to 24 h) or a click on "Aktualizuj". So the lists the README recommends are silently missing.

**Przyczyna:** antivirus/aegis/config.py:261 (feeds_enabled does not contain the three, on purpose) and controller.py: neither apply_settings() nor dashboard() connects a key with switched-off sources. set_feed_enabled() (line 2015) starts no download, and update_if_due() sees a recent last_update. README.md:181 and 187-190 never say that the sources have to be switched on.

**Propozycja:** When a key is saved for the first time, switch the three sources on, or offer to, and start an update. Fetch a source as soon as it is switched on in the tab. If there is a key but none of the three sources is on, say so on the main page and at the end of `aegis update`. Add a command that switches sources on and off, and one sentence about it to the README.

## 17. Listed addresses are not looked for in Python, Perl, PHP and .desktop files without '#!': the same downloader is a threat as .sh or .js and 'Obiekty czyste' as .py or as setup.py in a package

*baza wirusów 6, średnia; 4 of 4*

One address is in the database, and the same downloader exists in several languages. `aegis scan` reports pobierz.sh and pobierz.js. It says nothing about pobierz.py, pobierz.pl, pobierz.php, Faktura.desktop (Exec=sh -c 'curl ... | sh') and reqeusts-1.0.tar.gz with a setup.py that runs `curl ... | sh`, which is the usual shape of malware on PyPI. With '#!/usr/bin/env python3' as first line the same .py is found. Ruby files, .service files and Makefiles are passed over in the same way.
The README says that addresses are compared "ze skryptami i programami" and "w skrypcie i w programie liczy sie kazdy adres URL z listy, nawet w komentarzu". The descriptions of URLhaus and ThreatFox in the window say the same.

**Przyczyna:** antivirus/aegis/core/scanner.py:964-983: _may_fetch() accepts only certain first bytes and the endings in _SCRIPT_NAMES. That list has Windows script types, .js and .sh, but no .py, .pyw, .pl, .rb, .php, .desktop or .service.

**Propozycja:** Add those endings to _SCRIPT_NAMES. The existing limits (only the very address, at most 64 hosts) protect source trees. Extend RUNNABLE in tests/test_core_addresses.py with a .py without '#!', a .desktop file and a tar.gz with setup.py. Otherwise the README and the two descriptions have to name the types that are searched.

## 18. "Zakończ od razu": the question does not say that the program ends by itself in a minute, and stays on the screen afterwards

*okno i terminal 4, średnia; 3 of 3 with "zakończ od razu" (once in the window, twice by script); decided in the terminal: 1 of 1*

With the setting "Program, który szkodzi: zakończ od razu" the window still asks. It says "Program stoi i nic już nie zrobi. Jeśli go znasz ... wznów go. W przeciwnym razie zakończ go", offers "Zdecyduję później", and the state is "czeka na decyzję". Sixty seconds later Aegis ends the program and moves its file to quarantine. Only the log had said "za minutę go zakończę". Whoever chose "Zdecyduję później" or went to check loses a harmless program and its unsaved work.
The question then stays open unchanged. "Wznów - znam ten program" answers "PID 19496: program 19496 nie czeka na decyzję", without saying that it was ended or that its file is in quarantine.
The same out-of-date question remains when the decision is made in the terminal, which the README suggests: it said "Program stoi" while the resumed program encrypted everything. Screenshots: /tmp/weryfikacja/okno/zdjecia/q1.png, q3.png, q4.png, v2.png.

**Przyczyna:** antivirus/aegis/gui/app.py:1030-1054. `_refresh_suspended()` opens a question once per program and never looks at it again; `ask_about_suspended()` (1056) keeps no reference to it. `advise_suspended()` and `suspended_rows()` in gui/controller.py (1732 and the "state" above it) ignore `behavior_action`.

**Propozycja:** Remember the open questions. Close one, or replace its text by what has happened ("zakończony o ..., plik jest w kwarantannie"), as soon as its program is no longer waiting. With "zakończ od razu" say when it will be ended, in the question, on the dashboard and in `suspended list`, and do not offer "Zdecyduję później".

## 19. Protection of one folder in a terminal makes the window and `aegis status` say CHRONIONY for everything

*okno i terminal 6, średnia; 3 of 3 (once in the window, twice by script)*

Protection in the window is switched off, and the dashboard rightly says "UWAGA - Ochrona w czasie rzeczywistym jest wyłączona". As soon as somebody runs `aegis realtime --paths` for any other folder, for instance the laboratory of the README demo, the window turns green: "CHRONIONY - Wszystkie moduły ochrony działają poprawnie". `aegis status` says the same with exit code 0. Nobody guards Dokumenty, Pobrane and Pulpit, although the window lists them under "Pilnowane katalogi". A test virus put into Dokumenty stayed there, while the one in the laboratory was taken away. Screenshot: /tmp/weryfikacja/okno/zdjecia/S.png (bottom).

**Przyczyna:** antivirus/aegis/gui/controller.py. `_mark_running()` (1569-1586) writes only pid, start time and boot id into realtime-PID.json. `guarded_by()` (1590) therefore cannot tell what the other process guards, and `dashboard()` (2282-2283) drops the warning for any other process.

**Propozycja:** Put the guarded folders into the mark. Drop the warning only if all folders of the settings are covered; otherwise name what nobody guards: "Proces N pilnuje tylko ...; bez ochrony są: ...".

## 20. "Nieobsłużone zagrożenia: 1. Przenieś je do kwarantanny lub usuń." - the window neither names the file nor shows it anywhere

*okno i terminal 7, średnia; "Tylko zgłoś": 2 of 2 (window, script). After a second scan: 1 of 1 in the window.*

With "Szkodliwy plik: tylko zgłoś", a harmful file appears in Pobrane. The dashboard turns red with exactly this sentence, but the table in Skanowanie, the only place with buttons for quarantine and deleting, is empty. The name of the file is found only in the text of the Dziennik.
The same happens in ordinary use with default settings: scan a folder with a threat, then scan anything else. The table is emptied, the red sentence stays, and there is nothing left to select. Screenshots: /tmp/weryfikacja/okno/zdjecia/E.png and D3.png.

**Przyczyna:** antivirus/aegis/gui/controller.py:2243-2246 gives only the number, although `_outstanding` holds the paths. `_handle_event()` (676-690) keeps findings of realtime protection out of the table, and `start_scan()` clears the rows but not `_outstanding`.

**Propozycja:** Name the first few files in the sentence, and make them reachable: keep unhandled threats as rows on top of the results, whoever found them, or list them on the dashboard with the buttons, as is done for suspended programs.

## 21. Files above 64 MB are not checked: the terminal calls the folder clean, running protection says nothing

*pliki i kwarantanna 5, średnia; terminal 3 of 3, protection 2 of 2*

A folder with a 70 MB "instalator.exe" that begins with EICAR, `aegis scan`: "przeskanowane pliki 1, pominięte pliki 1 ... Nie znaleziono zagrożeń. Obiekty czyste.", exit code 0. Neither the name nor the reason appears; only --json has "plik zbyt duży". (The window does show the row "nie sprawdzono - plik zbyt duży".) Running protection leaves the same file in the protected folder without a line in terminal or log, and also says nothing about a zip with a password. Many installers are bigger than 64 MB. README: "każdy nowy lub zmieniony plik jest sprawdzany od razu".

**Przyczyna:** antivirus/aegis/cli.py:437-440 and 502-505: the summary only knows verdicts with .error or .incomplete. A file that is too big has .skipped, which the scanner keeps for exactly this purpose (core/scanner.py:714). realtime/watcher.py:1328-1330 only counts "skipped_large", which nothing displays, and verdict.incomplete is not used under realtime/ at all.

**Propozycja:** CLI: a third heading "Nie sprawdzono, bo są za duże" with the names, another closing sentence than "Obiekty czyste", and a decision about the exit code, to be written into README. Protection: one log line per file that was too big or only partly checked.

## 22. Innocent jobs in a terminal come to harm: killed along with the shell, or stopped for good after being let go

*śledztwo 8, średnia; (a) 3 of 3, with kill_process 2 of 2; (b) both times that the innocent foreground program was stopped at all; (c) 2 of 2; (d) 2 of 2*

(a) A loop with openssl is typed or pasted into a terminal where the user's `obliczenia.py &` is working. The trial clears that job by name (`wznowiono obliczenia.py: bardziej podejrzany jest bash`), and the record of the culprit holds one process, bash. „Zakończ” still kills both: `zakończono 3 z 3 procesów`. With kill_process it happens by itself after a minute. An editor with unsaved work started from that terminal would go the same way.
(b) An innocent program in the foreground of a terminal is stopped for 0.4 s and let go (`wznowiono konwersja.py`), but its shell has meanwhile put it into the background (`[1]+ Stopped`). At its first question to the user it stops by itself and is still stopped 30 s later; the user's answer goes to bash.
(c) A job the user had paused with Ctrl+Z is set going again.
(d) In the default mode, which promises to ask, typing `fg` five times for one's own stopped program, once it has been on the list for a minute, ends it and takes its file: `Ktoś uporczywie wznawia program zaszyfruj_archiwum.py, a to on niszczy pliki. Kończę go.`

**Przyczyna:** (a) antivirus/aegis/realtime/responder.py:1358: _kill_tree() takes everything from _collect_tree(), i.e. all descendants, also those who had a record of their own and were released.
(b) The shell notices that its foreground job has stopped and takes the terminal back; waking the job does not undo that.
(c) _freeze() (line 651) and _resume() (line 1002) do not note who was standing still beforehand.
(d) enforce() (line 914) counts a person typing `fg` like a helper that wakes the program 500 times a second.

**Propozycja:** None of these was tried.
(a) End only record.tree and the members of the same program; leave out programs that were cleared, or name them in the question.
(b) For a suspect in the foreground of a terminal, stop its shell first and wake it last, so that it does not notice.
(c) Note the state before SIGSTOP and leave out those already stopped when resuming.
(d) If find_waker() finds nobody, or the pace is a human one, hold the program down and ask.

## 23. Programs that keep their own data encrypted under an ordinary extension are taken for ransomware when they save it

*straty 6, średnia; false alarm 4 of 4; the program was also stopped and found guilty in 2 of 4 (in the other two it had finished first); vim 2 of 2 plus once in the harness*

A notes program has always stored its notes encrypted in .json files. It updates 20 of them, one every 0.2 s, as a synchronisation does. Aegis: '3 dokumenty zamienione w szum', suspends it and concludes 'to notatnik.py: odkad stoi, pliki sa bezpieczne - czeka na decyzje: zakonczyc albo wznowic'. Nothing was lost: the files were noise before.

Three saves within 10 minutes are enough for the false alarm. With the real vim, editing four text files that had long been encrypted with `vim -x` gives 'Szyfrowanie plikow w miejscu (nieprzypisany, ?) - 3 dokumenty zamienione w szum'.

The same applies to anything that keeps encrypted data in .txt, .md, .json or .xml since before protection was switched on. KeePass-like .kdbx and .gpg password stores raised nothing.

**Przyczyna:** documents.py 94-101 listed(): every file with a typed extension present at the start is taken for a sound document without anybody having looked. When it is rewritten, watcher.py 1206 _judge() finds noise and behavior.py 1265 _check_sealed() records a loss, because fits_name is False and no comparison with the former content is made.

**Propozycja:** When a document nobody has looked at yet turns out to be noise, check a few of its neighbours that have not been touched (same folder and extension): if they are noise as well, that is their normal state and nothing was lost. Or look at the listed documents at leisure in the background after the start and correct the register with seen(path, False). The beginning of the content could also decide: 'VimCrypt~' is easy to recognise.

## 24. A file that is still being written counts as destroyed after 0.3 s without a write: a downloader refreshing existing files is stopped and leaves them truncated

*straty 7, średnia; 4 of 4; 2 of 2 with the local HTTP server*

A small program brings 20 existing Word files up to date over a slow line, six at a time, writing 256 KB into each every 1.3 s. Each half-written file is counted as '... zamienione w szum'; the program is suspended and found guilty: 'to pobierz.py: odkad stoi, pliki sa bezpieczne'. Six documents are left truncated, and stay so if the user chooses 'zakoncz' ('calych plikow 12 z 20').

It needs at least three existing docx, zip, pdf or png files being overwritten in place at the same time with pauses longer than 0.3 s: a script with several connections, probably also an FTP client. curl -Z and wget, which write small pieces, were not affected; neither were new files.

**Przyczyna:** watcher.py 128 _SETTLED_SEC = 0.3, used at 1178 and 1234-1236: an archive, PDF or PNG without its end is 'unfinished' only if it was touched within the last 0.3 s, otherwise it is spoiled. Whether somebody still has the file open for writing is not asked, although the tracker knows (attribution.py, _held/_open).

**Propozycja:** Before judging a missing end, or zeros, as a loss, ask whether some process still has the file open for writing, and wait as long as it does, up to a limit such as 30-60 s. Noise at the beginning can still be judged at once, so real encryption is not noticed any later.

## 25. Photos, Word files and PDFs larger than 64 KB: noise after the first 64 KB, or only in the middle, goes unnoticed although the documentation says it is checked

*straty 8, średnia; photos 3 of 3 (2 with watchdog 7.1.1, 1 with 3.0.0) plus once in the harness; docx, pdf and the mixed set once each*

Ordinary photos keep their first 64 KB and everything after that is overwritten with noise: 0 of 40 survive and Aegis says nothing (script). Harness with 660 KB photos: 0 of 24. The same for .docx of about 490 KB and .pdf of about 530 KB of which only the middle is scrambled (90 KB left alone at both ends): 0 of 24 each. All types mixed with 70 KB left at both ends: 0 of 96, no alarm.

Leaving only 4 KB alone is noticed, and so are docx and png without their end.

**Przyczyna:** filetypes.py falls_apart() and its helpers get only the first 64 KB (ENTROPY_PREFIX_BYTES). _goes_wrong_later() (watcher.py 1263), which samples the rest, returns at once unless the content is text. expected_end() knows zip, PDF and PNG but not JPEG, and sees only that the end is there.

**Propozycja:** Sample further places for structured types too. For JPEG, look for impossible byte pairs after 0xFF (_NOT_JPEG) in a few 4 KB pieces beyond the prefix: noise has about 16 bytes 0xFF per piece, a real picture never has the forbidden followers. For zip, follow the central directory at the end and check that PK\x03\x04 stands at a few of the offsets it names; for PDF the same with the xref table. Otherwise correct the documentation.

## 26. The test commands printed in README.md fail on an ordinary computer

*symulator i dokumentacja 5, średnia; Simulator test in every run with a home under /home (7 of 7). Tmpfs test 12 of 12 in a series, one pass among the other runs; 0 of 12 on ext4. Container test 3 of 3.*

- `cd malware-sim && python3 -m pytest` as a user whose home is /home/ala: `FAILED tests/test_safety.py::test_forbidden_reason_refuses[/home-domowy]`, 1 failed, 414 passed. It passes with HOME=/root or a home elsewhere, which is how it was developed.
- `cd antivirus && python3 -m pytest` with /tmp on a tmpfs: `FAILED tests/test_ui_cli.py::test_what_was_not_examined_completely_is_named_with_the_reason`.
- In a user namespace, as in containers without real root, where /proc/self belongs to 'nobody': test_core_quarantine.py::test_a_file_in_another_container_is_not_mistaken_for_one_here fails too.

Whoever takes over the project sees failures at the first check.

**Przyczyna:** - malware-sim/tests/test_safety.py:36 expects 'domowy', but safety.py:289-290 answers 'nadkatalog katalogu domowego (/home)' when the home lies under /home.
- antivirus/tests/test_ui_cli.py:361 expects kopia00.7z among the 20 names shown, but the scanner reports files in no fixed order.

**Propozycja:** - Expect 'domow' in the first test.
- Sort the partly examined files before cutting the list at 20, which also helps the user.
- Skip the container test unless /proc/self belongs to uid 0.
- Run both suites once with HOME=/home/x and TMPDIR on a tmpfs before hand-over.

## 27. The filter for incoming rows accepts numbers that half the world connects to (8.8.8.8, 1.1.1.1), and patterns that can never match are reported as imported

*baza wirusów 7, drobna; a) 5 of 5; b) 4 of 4*

a) A ThreatFox list with 8.8.8.8:53 and 1.1.1.1:443 (confidence 75) is accepted. From then on every program that reaches one of them over TCP, for instance a browser with encrypted DNS, raises an alarm. An innocent program that contacted both was suspended ("czeka na decyzje: zakonczyc albo wznowic"). com.pl, github.io, cloudfront.net and dns.google pass as domains, too; with com.pl listed, `curl https://www.poczta.com.pl/...` counts as a listed address. I cannot prove without a network that such rows are on the real lists.
b) A user imports {"kind": "pattern", "value": "FAKTURA-2026-ABCDEF-BACKDOOR"}. The answer is "Zaimportowano: nowych 1" and `db stats` counts it, but a file with exactly this text is "Obiekty czyste". Written in hexadecimal it is found (71 points). Nothing tells the user that hexadecimal is expected.

**Przyczyna:** antivirus/aegis/core/signatures.py:196-233, acceptable(). For IPV4 it only asks is_global, while for names there are _SHARED_HOSTS and _NAMED_EVERYWHERE. For PATTERN it only counts hex digits (is_too_generic) and never tries compile_pattern(), which later raises PatternError; _compile_patterns() then skips the row silently.

**Propozycja:** a) Add a small set of public DNS numbers (8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220) and the most common shared suffixes to the filter. b) In acceptable(), return False if compile_pattern(value) raises, so that the row is counted under "Pominieto". Mention hexadecimal in the README.

## 28. One damaged page costs all hashes collected from MalwareBazaar and the user's own list, although every row could still be read; the message promises the opposite, and a job with --json tells nobody

*baza wirusów 8, drobna; 3 of 3; reading the rows from the file put aside: 1 of 1*

7800 collected hashes and one hash imported by hand, then a single 4 KB page of signatures.db is spoiled. The next command puts the file aside and begins a new one. After the update there are 300 hashes from MalwareBazaar instead of 7800, the user's own list is gone, and a file it used to call critical is "Obiekty czyste". From the file put aside all 7842 rows could still be read by row number.
The message says "Reszte przywroci aktualizacja". For MalwareBazaar and ClamAV that is wrong: the README explains that these hashes cannot be downloaded a second time.
If the first to notice is a job with --json (`aegis scan --json`, `aegis update --json`), nothing appears on stdout, stderr or in the JSON, only in aegis.log. The window and `aegis status` say nothing about it later.

**Przyczyna:** antivirus/aegis/core/signatures.py:558-600, _start_over() keeps nothing but the built-in rows. The reason given at the top of the module (lines 24-28, "Everything in this one can be had again, from the program itself and from the next update") does not hold for sources with snapshot=False or for imports. notice lives only in the memory of the process that noticed, and cli.py:373 returns before printing it when --json is used.

**Propozycja:** After beginning the new database, read the old one by rowid in small steps, skip what raises, and take over the rows of sources that cannot be fetched again (snapshot=False, unknown ids, import). Correct the message. Keep the notice in the meta table until the window or a command without --json has shown it, and add it to the JSON output.

## 29. Smaller statements in the window, terminal and README that are untrue, missing or wrong Polish

*okno i terminal 8, drobna; a, b, c, d, e, i and "1 plików": 2 of 2 each (by hand in the window or terminal, and by script); capital-letter SHA-256, f and g: seen once each; the other texts of h: every time they came up*

a) A scan of more than 40,000 files, so every "Pełne skanowanie", shows "41770/40000" with a full bar for the rest of the time; the terminal shows "43968/40000".
b) Dziennik, filter "Tylko błędy": only errors among the last 200 entries are shown, so an older one gives an empty page, and back on "Wszystko" it is gone as well.
c) Clean system files (git, bash, docker, pg_ctl; 38 of 3,689 checked) are "czysty" but carry a threat name such as Heur.Suspicious.ApiStrings, while the details say "Nic podejrzanego nie znaleziono ... ani w budowie pliku".
d) Restoring a stopped program promises "nie będzie jej więcej zgłaszać", but the next run is stopped and asked about again.
e) Buttons without an answer: "Aktualizuj bazę" without a network fails silently, and "Przeskanuj ponownie" shows no result. "Kwarantanna" in the details window changes nothing visible, and a second click says "Nie udało się" although the file is in quarantine.
f) For the same folder the terminal reports "wykryte zagrożenia 6" and exit code 1, while the window and the log of that very run say 0 (files of level niski).
g) README demo: after step 1 the terminal is in malware-sim, so `cd antivirus && python3 -m aegis suspended list` ends in "No such file or directory".
h) Wrong plural forms: "1 plików", "4 plików", "3 źródeł". English inside Polish sentences: "Nie można usunąć pliku: Permission denied", and all of argparse's error messages.
i) Any nonsense typed into "Zaufane pliki" or "Wykluczone ścieżki" is answered with "Zapisano."; a SHA-256 in capital letters is accepted but has no effect.

**Przyczyna:** a) gui/app.py:1105 and cli.py:419 ignore `progress["estimated"]`, which gui/controller.py:1118 sets; the cap is at 1201. b) app.py:1407 takes `log_history(200)` and filters afterwards. c) controller.py:807 and 941. d) app.py:1626-1627; `is_trusted` is only asked in core/scanner.py. e) app.py:1737 and 1643 (nothing returned to `_carry_out`), and the button in `show_details()` (1576) lacks the `_already_gone` check. f) cli.py `_threats_of()` counts level niski, controller.py `_finish_scan()` does not. g) README.md lines 149 and 153. h) app.py:1116, controller.py:1186, feeds.py:1401; `count_pl()` in engine/verdict.py is not used there; `strerror` is shown as it is. i) `apply_settings()` does not check list fields.

**Propozycja:** a) Show an indeterminate bar and only the number done when the total is an estimate. b) Filter first, then take the last 2,000. c) No threat name for a clean result. d) Say that the promise holds for the file, not for what the program does. e) Return a sentence for each of these, and close the details or disable the button after success. f) Count alike in both. g) `(cd antivirus && ...)` in brackets. h) Use `count_pl()` and translate the usual reasons. i) Refuse what is not 64 hexadecimal digits, lower the case, and refuse relative paths.

## 30. A restored file loses its access list, and the group may read and write what was closed to it

*pliki i kwarantanna 8, drobna; 2 of 2*

A file shared with one more person by an ACL, into quarantine and back. Before: user::6, user:3299:6, group::0, mask::6, other::0. After: user::6, group::6, other::0. The person it was shared with has lost access, and the owning group, which had none, may now read and write. Extended attributes (user.xdg.origin.url and the like) are gone, too. The result says ok, without a note. This matters where several users share a group.

**Przyczyna:** antivirus/aegis/core/quarantine.py:585 stores only the mode bits, date and owner. With an ACL the group bits of st_mode are the mask, so chmod() at line 723 turns the mask into rights of the group.

**Propozycja:** Store os.listxattr()/os.getxattr() in the description and set them again after chown and chmod, the ACL last. If that is not possible, clear the group bits and say so in ActionResult.note.

## 31. The demonstration in README.md cannot be typed as printed: 4 of its 7 commands fail with 'No such file or directory'

*symulator i dokumentacja 6, drobna; 2 of 2*

README.md:123 says 'Trzy terminale, wszystkie w katalogu repozytorium'. Every command starts with `cd malware-sim && ...` or `cd antivirus && ...`, so after its first command a terminal is no longer in the repository. Two terminals are busy, so the rest goes into the first one. There `cd antivirus && python3 -m aegis suspended list`, `suspended end PID`, `restore` and `clean` all end with `bash: cd: antivirus: No such file or directory` (or malware-sim). Because of `&&` nothing is executed.

The section 'Testy' has the same problem: `cd malware-sim && python3 -m pytest` fails right after `cd antivirus && python3 -m pytest`.

**Przyczyna:** README.md:123-165 and 257-267: the printed commands change the directory and nothing leads back.

**Propozycja:** Put each command in parentheses, `(cd antivirus && python3 -m aegis suspended list)`, or name the folder once per terminal and print the commands without `cd`.

## 32. Small wrong statements in documents, terminal and docstrings, and a pip installation that cannot work (collected)

*symulator i dokumentacja 8, drobna; 2 of 2 each, except: item 1 three times; item 6 once; item 8 whenever the key fell into the stand-in's start (about 20-80 ms here, 6 times)*

1. `aegis status` always shows 0 for 'przeskanowane pliki (sesja)', 'wykryte zagrożenia (sesja)' and 'alerty behawioralne', also seconds after running protection reported 8 threats and 4 alerts.
2. antivirus/pyproject.toml offers installation (scripts aegis, aegis-gui), but `pip install ./antivirus` always fails: 'Cannot access .../antivirus/../README.md (or anything outside ...)'. Without that line it installs and both commands start.
3. `list` and `run full-demo`: 'czysta ma być tylko grupa kontrolna'. Also clean in the scan: the 60 *.aegislocked files, atrapa_full-demo.py, the key file, entropia.bin, kopie_w_tle.txt.
4. malware-sim/README.md:78 says of `benign`: 'nic'. Once `heuristics` or `full-demo` has run in the sandbox, every later command that writes the report brings 'Zagrożenie (niski): Heur.Suspicious.ApiStrings - .../aegis-sim-report.json', the simulator's own report.
5. Refusal for a foreign folder: '`clean` usunąłby je potem razem z piaskownicą'. Not true: clean leaves foreign files, as SAFETY.md says.
6. ARCHITECTURE.md:134 'każdego procesu osobno' and behavior.py:39-40 'ten processes writing three files each never look like one process writing thirty'. In fact 12 processes of one program with two files each were counted and stopped together ('procesów: 12').
7. `simulator status` prints an unquoted path; with a blank in it the command ends in 'cd: too many arguments'.
8. Ctrl+C in the first moments of `run`: a traceback, then 'ANTYWIRUS ZAKOŃCZYŁ ATRAPĘ (SIGINT). Tak ma być.' and code 0, with no antivirus around.
9. `sink --log` to a place that cannot be written: no log and no word about it.
10. payloads/__init__.py: the action kinds 'mirror BehaviorKind'; 'file_read' does not exist there.
11. With the simulator alone (its future branch), every run still advises `cd .../antivirus` and `python3 -m aegis scan`; that folder is not there.

**Przyczyna:** 1: aegis/cli.py:960-963 counts only its own process. 2: antivirus/pyproject.toml:9, readme outside the project folder. 3: scenarios.py:134-135. 4: texts such as 'vssadmin / bcdedit / wbadmin' in the details of heuristic_samples.py go into the report. 5: safety.py:735-736. 6: written before programs were judged as a whole. 7: simulator/cli.py:393 without in_a_command. 8: launcher.py:73-75 takes any signal for the antivirus. 9: sink_server.py:193-198 swallows the error. 10: fake_exfil.py:116. 11: simulator/cli.py:242-251 and 393.

**Propozycja:** 1: take the numbers from the realtime-PID.json mark of the running protection, or leave the rows out. 2: drop the readme line or put a README into antivirus/. 4: reword those details. 8: treat SIGINT as 'Przerwano' with code 1. 9: try to open the log at start and refuse. 11: print the advice only if the folder exists. The rest are corrections of text, plus in_a_command() for item 7.
