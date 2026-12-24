EncryptIt 1.0.7

Please update. This version fixes problems that could leave files out of an archive or let someone past the app lock.

Fixed: your files
- An archive could be saved with files missing if the phone cleared the app's temporary space during a job. Every job now checks that everything is there, and stops and names the file if it isn't.
- Leaving the app after sharing files to it stopped the job.
- Exporting over a larger file of the same name deleted that file and saved nothing.
- If the app was closed part way through saving, a broken file looked finished. Unfinished files now end in .part, and the app tells you next time you open it.
- If saving to your chosen folder failed, the private copy was lost too.
- With separate archives, one bad file stopped the rest.
- Long file names, files with the same name, and names ending in capitals such as BACKUP.AGE are handled properly.
- Folders keep the original dates of their files.
- More archives from other apps open, including ones with links or more than 20,000 files.

Fixed: app lock
- Some lists and dialogs stayed usable on top of the locked screen. Everything now closes when the app locks.
- Going to pick a file no longer closes the form you were filling in.

Fixed: everything else
- EncryptIt is now offered when you tap an .age file in a file manager.
- Choosing hundreds of files no longer freezes the screen.
- Changing to dark mode, a larger text size or a split screen no longer closes the form. Backing out of the folder picker keeps what you entered.
- Shared text, links and broken shares now get a clear message.
- Whole rows can be tapped in Settings, screen readers read them properly, and large text fits.

New
- "Guide me to remove originals" now walks you through it: test the copy, keep a second one, then remove the originals yourself.
- Every open-source licence can be read inside the app.

Your files and settings stay as they are. Install over your current EncryptIt.
