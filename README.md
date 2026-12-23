# Quick Drop

Send and receive files between your Mac and Android phones, using the phone's built-in Quick Share. Nothing to install on the phone.

Quick Drop is a native macOS app for Apple silicon Macs, with an AirDrop-style window and a menu bar item.

## Features

- **Receive:** Quick Drop shows up in Quick Share on nearby Android phones. A floating panel at the top right asks you to accept, even when the window is closed; accepted files go straight to Downloads (or a folder you choose in Settings).
- **Send:** drop files on a nearby phone, or choose Send Files and pick a phone. Phones that aren't listed can scan a QR code.
- **Share menu:** choose **Quick Drop** in the Share menu (Finder, Photos, Preview, Safari and other apps), next to AirDrop. Finder also has **Services → Send with Quick Drop**.
- **Drag to the menu bar:** drag files toward the Quick Drop menu bar icon and a tray drops down saying "Drop files here to send". Drop them, then click a phone in the tray (or Show QR code); the tray shows the progress. Esc or a click outside clears it.
- **You always pick the phone:** dropping files anywhere (window, tray, Share menu) never sends on its own.
- **Menu bar:** Accept / Decline for waiting requests (the icon shows a red dot), a progress ring around the icon during transfers, discovery on/off, Send Files and recent transfers.

Your Mac and the phone must be on the same Wi-Fi network.

## Install

Download the latest `.dmg` from [Releases](https://github.com/iamusamaiqbal/quick-drop/releases), open it and drag Quick Drop to Applications.

Builds aren't notarized by Apple yet, so macOS blocks Quick Drop the first time you open it. To allow it:
1. Open Quick Drop from Applications. When macOS says it can't be opened, click **Done**.
2. Open **System Settings → Privacy & Security** and scroll down to Security.
3. Next to "Quick Drop was blocked", click **Open Anyway**, then confirm with your password or Touch ID.
4. Click **Open** in the last dialog. You only need to do this once.

Open Quick Drop once so it appears in the Share menu. If it's missing there, turn it on in **System Settings → General → Login Items & Extensions → Sharing**.

Requires an Apple silicon Mac with macOS 14 or later.

## How it works

- `macos/Runner/QuickDropUI.swift`: the SwiftUI interface (main window, Send sheet, Settings).
- `macos/ShareExtension/`: the Share menu extension; it hands shared files to the app.
- `macos/Runner/NativeServices.swift`: Bonjour, menu bar item, folder access.
- `lib/`: a headless Flutter/Dart engine implementing the Quick Share LAN protocol (UKEY2 handshake, encrypted frames, file payloads), built from Google's Apache-2.0 `nearby` and `ukey2` protocol definitions in `protos/`.

See `docs/design.md` for the design.

## Architecture

The SwiftUI app and the headless Dart engine talk over two Flutter method channels. The engine owns all networking and cryptography; Swift owns the UI and the macOS integrations.

```mermaid
flowchart LR
  subgraph mac["Quick Drop.app (macOS)"]
    direction TB
    subgraph swift["Swift layer"]
      UI["QuickDropUI.swift<br/>window · Send sheet · Settings"]
      Tray["DropTray.swift<br/>menu bar drop tray"]
      Native["NativeServices.swift<br/>Bonjour · menu bar · request panel ·<br/>folder bookmarks · launch at login"]
      Share["ShareExtension<br/>Share menu → hands files to app"]
    end
    subgraph dart["Headless Dart engine (lib/)"]
      Bridge["services/ui_bridge.dart"]
      Ctrl["services/controller.dart<br/>TCP server · discovery · transfers"]
      Proto["protocol/<br/>frames · UKEY2 · SecureMessage ·<br/>sessions · QR code"]
    end
    UI <-->|"quickdrop/ui"| Bridge
    Tray --> UI
    Share -->|"open files with app"| UI
    Native <-->|"quickdrop/native"| Ctrl
    Bridge --> Ctrl --> Proto
  end
  Phone["Android phone<br/>(built-in Quick Share)"]
  Native <-.->|"mDNS _FC9F5ED42C8A._tcp"| Phone
  Proto <-->|"TCP over Wi-Fi LAN<br/>(encrypted)"| Phone
```

## Protocol flow

Every connection, in either direction, goes through the same steps. The PIN on both screens comes from the UKEY2 auth string, so matching PINs mean no one is in the middle.

```mermaid
flowchart TD
  A["TCP connect"] --> B["ConnectionRequest<br/>(plaintext, sender's name and device type)"]
  B --> C["UKEY2 handshake<br/>P-256 ECDH, SHA-512 commitment"]
  C --> D["Derive keys with HKDF-SHA256<br/>→ AES-256-CBC + HMAC-SHA256 keys, 4-digit PIN"]
  D --> E["ConnectionResponse ×2<br/>(plaintext)"]
  E --> F["Encrypted from here on:<br/>PairedKeyEncryption / PairedKeyResult"]
  F --> G["Introduction<br/>file names, sizes, text items"]
  G --> H{"Receiver accepts?"}
  H -- "Decline / timeout" --> R["Response: REJECT → disconnect"]
  H -- "Accept" --> I["Response: ACCEPT"]
  I --> J["File payloads in chunks<br/>(Quick Drop sends 512 KB; sequence-numbered, HMAC checked)"]
  J --> K["Last chunk: size checked → rename<br/>.name.quickdroppart → name"]
  K --> L["Disconnection"]
```

### Receiving from a phone

```mermaid
sequenceDiagram
  autonumber
  participant P as Android phone
  participant N as NativeServices (Bonjour)
  participant E as Dart engine
  participant U as You (request panel)
  N-->>P: Advertise _FC9F5ED42C8A._tcp (Mac name, device type)
  P->>E: TCP connect + ConnectionRequest
  P->>E: UKEY2 ClientInit
  E->>P: UKEY2 ServerInit
  P->>E: UKEY2 ClientFinished
  Note over P,E: Both sides derive the same keys and PIN
  E-->>P: Encrypted PairedKey frames
  P->>E: Introduction (files, sizes)
  E->>U: Floating panel: sender, files, PIN
  alt Accept
    U->>E: Accept
    E->>P: Response ACCEPT
    P->>E: File chunks
    E->>E: Write .quickdroppart, check size, rename
    E->>U: "Saved" card, Reveal in Finder
  else Decline or no answer in 2 minutes
    E->>P: Response REJECT
  end
```

### Sending to a phone

A Mac can't send the Bluetooth "wake" that makes phones advertise, so a phone is found in one of two ways: it already has Quick Share's receive screen open, or it scans Quick Drop's QR code.

```mermaid
sequenceDiagram
  autonumber
  participant U as You
  participant E as Dart engine
  participant N as NativeServices (Bonjour)
  participant P as Android phone
  U->>E: Drop files / Share menu / Send Files
  E->>N: Browse for Quick Share devices
  alt Phone's receive screen is open
    P-->>N: Advertises with its name
    N->>E: Device found → shown in list
    U->>E: Pick the phone
  else Phone scans the QR code
    P-->>N: Advertises with a token derived from the QR key
    N->>E: Token matches this QR session
    E->>E: Connect automatically (files are already chosen)
  end
  E->>P: TCP connect, ConnectionRequest, UKEY2
  Note over E,P: PIN shown on both screens<br/>(QR: signed handshake lets the phone skip its prompt)
  E->>P: Introduction (names, sizes, MIME types)
  P->>E: Response ACCEPT
  loop each file, 512 KB chunks
    E->>P: Payload chunk (encrypted)
  end
  E->>P: Disconnection
```

### Incoming transfer states

```mermaid
stateDiagram-v2
  [*] --> connecting: phone connects
  connecting --> waitingForYou: introduction received
  connecting --> [*]: handshake failed (not shown)
  waitingForYou --> transferring: Accept
  waitingForYou --> declined: Decline / 2-min timeout
  transferring --> completed: all files received and size-checked
  transferring --> canceled: you or the phone cancels
  transferring --> failed: connection lost / protocol error
  completed --> [*]
  declined --> [*]
  canceled --> [*]
  failed --> [*]
```

## Security notes

- **No auto-accept by default.** Every incoming transfer needs your approval unless you turn on auto-accept in Settings.
- **PIN check.** The 4-digit PIN is derived from the encrypted session exactly as Android does, so the PIN on the Mac and on the phone should always match. If they don't, decline.
- **Safe file names.** Names from the phone are stripped of folders, control characters and leading dots, shortened to fit macOS's 255-byte limit, and never overwrite an existing file (`photo 2.jpg`).
- **Nothing half-finished.** Files are written as hidden `.name.quickdroppart` files and renamed only after exactly the announced number of bytes has arrived. Canceled or failed transfers delete them.
- **Nothing stored before you approve.** File and text payloads that arrive before you accept end the connection. Frames are capped at 5 MB, at most 8 byte payloads are reassembled at once, and a transfer may announce at most 100 text items, so a device on the network can't make Quick Drop use unbounded memory.

## Build

Requires Flutter and Xcode on an Apple silicon Mac.

```sh
flutter pub get
flutter test
flutter build macos --release
open "build/macos/Build/Products/Release/Quick Drop.app"
```

`tool/fake_phone.dart` acts like an Android phone sending files, and `tool/fake_receiver.dart` like a phone with Quick Share open that accepts files, for testing without a phone.

## Notes

Quick Drop isn't affiliated with or endorsed by Google. Quick Share is a trademark of its owner.

Files in `protos/` are from Google's `nearby` and `ukey2` projects and remain under the Apache License 2.0 (`protos/LICENSE-Apache-2.0`). The rest of the code is under the MIT License (`LICENSE`).
