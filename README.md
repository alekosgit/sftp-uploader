# SFTP Uploader

A small, single-file Windows app that picks up files from a local folder and uploads them to an SFTP server, on demand or on a schedule.

## Features

- **One `.exe`**, self-contained: no .NET install needed on the target PC (Windows x64).
- **Connection settings:** host, port, username, password and remote folder. Missing remote folders are created automatically.
- **File selection:** local folder plus a file mask, e.g. `*.csv;*.txt`. Files still being written by another program are skipped and retried next run.
- **After upload:** move the local file to an `Archive` subfolder (default), delete it, or keep it.
- **Safe uploads:** every upload is size-checked. An optional mode uploads as `.part` and renames when complete, so the receiving side never sees half-written files. An "overwrite existing remote files" switch controls duplicates.
- **Schedule:** every N minutes, or daily at set times (e.g. `08:00, 14:30`) on chosen weekdays. With a schedule on, the app keeps running in the system tray. Optional *Start with Windows*.
- **Encrypted settings:** stored in `%APPDATA%\SftpUploader\settings.dat` and encrypted with Windows DPAPI. By default only the same Windows user on the same PC can decrypt the file.
- **Shared settings (optional):** tick **Share these settings with all users of this PC** and save. Settings and logs then live in `%ProgramData%\SftpUploader`, and every Windows user on that PC can use and change them.
- **Host key check:** the server's SHA256 host key is trusted on first connect and verified on every later connection. A changed key blocks the upload until you click **Reset**.
- **Logs:** one file per day in `%APPDATA%\SftpUploader\logs` (or the shared folder above), kept for 60 days.

## Usage

```
SftpUploader.exe              open the settings window
SftpUploader.exe --minimized  start hidden in the system tray
SftpUploader.exe --run        upload once with the saved settings, no window, then exit
                              (exit code 0 = success, 1 = failure; for Windows Task Scheduler)
```

1. Run the app, then fill in the server details and folders.
2. Click **Test connection**, then **Save settings**.
3. Click **Upload now** to try it once.
4. Tick **Enable schedule**, set the interval or times, and save.

> Unless you share them, settings are encrypted per Windows user, so configure the app while logged in as the account that will run the uploads.

> **Sharing and security:** a shared file is encrypted for the PC, not for one person. It cannot be read on another PC, but anyone who can sign in to this one could recover the SFTP password or change where files are sent. The local folder must also be one that every user can open. *Start with Windows* stays a per-user choice.

## Build

Requires the .NET 10 SDK.

```
dotnet publish -c Release -o publish
```

This produces `publish\SftpUploader.exe` (~50 MB, self-contained, single file).

Built with [SSH.NET](https://github.com/sshnet/SSH.NET) and WinForms. All code is in `Program.cs`.
