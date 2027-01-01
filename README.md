# MotoParts Italia – versione aggiornata

## Avvio su Windows
1. Estrai la cartella `motoparts_italia_mvp` in Download.
2. Apri la cartella estratta e poi la sottocartella `motoparts_italia_mvp` che contiene `app.py`.
3. Nella barra dell'indirizzo di Esplora file scrivi `cmd` e premi Invio.
4. Nel Prompt dei comandi esegui:
   `"%LocalAppData%\Programs\Python\Python314\python.exe" -m pip install -r requirements.txt`
5. Poi esegui:
   `"%LocalAppData%\Programs\Python\Python314\python.exe" app.py`
6. Lascia aperta la finestra nera e apri Edge su `http://127.0.0.1:5000`.

## Nuove funzioni
- Ogni utente che ha effettuato l'accesso può modificare o eliminare i propri annunci.
- È possibile caricare fino a 5 fotografie JPG, PNG o WEBP per annuncio.
- Le fotografie vengono mostrate nella scheda dell'annuncio.
- Se viene riutilizzato un database della versione precedente, la colonna delle fotografie viene aggiunta automaticamente.

## Conservare gli annunci già creati
Se vuoi mantenere gli account e gli annunci della vecchia versione, copia il file `motoparts.db` dalla vecchia cartella del programma nella nuova cartella, accanto a `app.py`, prima del primo avvio. Non sovrascrivere il file se contiene già dati più recenti. Fai prima una copia di sicurezza.

## Nota
Questa è una versione di prova locale: gli annunci sono visibili solo sul computer che esegue il programma. Prima di pubblicarla online servono ulteriori interventi di sicurezza, hosting e privacy.
