# Finding your Plex server ID

The bridge's `PLEX_SERVER_ID` setting restricts logins to users who own or have shared access to specific Plex servers. See [Restricting logins to your Plex server](../README.md#restricting-logins-to-your-plex-server) in the README.

The value you need is the server's **machine identifier**: a 40-character hex string such as `a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0`. Use any of these methods; they all return the same value.

## Option 1: the `/identity` page (easiest)
1. From a device on the same network as your Plex server, open `http://<your-server-ip>:32400/identity` in a browser. On the server itself, use `http://localhost:32400/identity`.
2. You'll see a short XML response like this:
   ```xml
   <MediaContainer size="0" claimed="1" machineIdentifier="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0" version="1.41.0.1234"/>
   ```
3. Copy the value of `machineIdentifier`.

From a terminal you can do the same in one line:
```bash
curl -s http://<your-server-ip>:32400/identity | grep -o 'machineIdentifier="[^"]*"'
```

## Option 2: Plex Web
1. Sign in at [app.plex.tv](https://app.plex.tv) as the server owner.
2. Open **Settings** (the wrench icon), then pick your server under **Settings → [your server name] → General**.
3. The address bar now reads `.../settings/server/<machineIdentifier>/general`. Copy the long hex string between `/server/` and the next `/`.

You can also open any movie or show on the server. The address bar then contains `#!/server/<machineIdentifier>/details?...`.

## Option 3: the server's `Preferences.xml`
The ID is stored as `ProcessedMachineIdentifier` in Plex Media Server's `Preferences.xml`:

| Install | Location |
| :--- | :--- |
| Docker (linuxserver / official image) | `<your config volume>/Library/Application Support/Plex Media Server/Preferences.xml` |
| Linux (native package) | `/var/lib/plexmediaserver/Library/Application Support/Plex Media Server/Preferences.xml` |
| Synology (DSM 7) | `/volume1/PlexMediaServer/AppData/Plex Media Server/Preferences.xml` |
| macOS | `~/Library/Preferences/com.plexapp.plexmediaserver.plist` (key `ProcessedMachineIdentifier`) |
| Windows | Registry: `HKEY_CURRENT_USER\Software\Plex, Inc.\Plex Media Server`, value `ProcessedMachineIdentifier` |

For the file-based installs:
```bash
grep -o 'ProcessedMachineIdentifier="[^"]*"' "/path/to/Preferences.xml"
```

## Several servers
Collect the ID of each server whose users should be allowed in, then join them with commas, without spaces: `PLEX_SERVER_ID=<id-1>,<id-2>`. Someone who has access to any one of these servers can log in.

## Check that it took effect
On startup the bridge logs `PLEX_SERVER_ID set: only users with access to N configured Plex server(s) may log in`. If instead you see a warning that **any** Plex account can log in, the check is off. Either the variable is not reaching the container, or its value contains no IDs (for example, it is blank). The bridge still starts in that case, so check the log after changing it.
