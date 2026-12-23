// Quick Share sessions over Wi-Fi LAN: the receiving (server) side and the
// sending (client) side, plus the encrypted payload layer they share.

import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:fixnum/fixnum.dart';
import 'package:path/path.dart' as p;

import '../proto/offline_wire_formats.pb.dart' as ow;
import '../proto/proto/sharing_enums.pbenum.dart' as se;
import '../proto/wire_format.pb.dart' as wf;
import 'crypto.dart';
import 'endpoint_info.dart';
import 'frame_io.dart';
import 'qr_code.dart';
import 'secure_channel.dart';
import 'ukey2.dart';

const Duration handshakeTimeout = Duration(seconds: 15);
const Duration userDecisionTimeout = Duration(minutes: 2);
const Duration keepAliveInterval = Duration(seconds: 10);
const int fileChunkSize = 512 * 1024;
const int maxBytesPayload = 5 * 1024 * 1024;

/// How many BYTES payloads may be reassembled at once. Real senders send them
/// one after another; the cap stops a peer that has only completed the
/// handshake (no user approval yet) from making us buffer
/// unlimited × [maxBytesPayload] bytes.
const int maxConcurrentBytesPayloads = 8;

/// Most text items (links, notes…) one transfer may announce. Each can be up
/// to [maxBytesPayload] bytes once accepted.
const int maxTextItems = 100;

/// Largest file name we write, in UTF-8 bytes. macOS limits a name to 255
/// bytes (NAME_MAX); this leaves room for the hidden
/// `.<name>.quickdroppart` temp name and a " 2"-style suffix.
const int maxFileNameBytes = 200;

enum TransferOutcome {
  completed,
  declinedByUser,
  rejectedByPeer,
  canceledByUser,
  canceledByPeer,
  notEnoughSpace,
  unsupported,
  timedOut,
  failed,
}

class SessionResult {
  SessionResult(this.outcome, {this.error, this.savedFiles = const [], this.texts = const []});
  final TransferOutcome outcome;
  final Object? error;
  final List<String> savedFiles;
  final List<ReceivedText> texts;
}

class ReceivedText {
  ReceivedText(this.kind, this.text);
  final TextKind kind;
  final String text;
}

enum TextKind { text, url, address, phoneNumber }

class AttachmentInfo {
  AttachmentInfo({required this.name, required this.size, this.mimeType});
  final String name;
  final int size;
  final String? mimeType;
}

class IncomingRequest {
  IncomingRequest({
    required this.senderName,
    required this.deviceType,
    required this.pin,
    required this.files,
    required this.textTitles,
    required this.wifiNetworks,
  });

  final String senderName;
  final DeviceType deviceType;
  final String pin;
  final List<AttachmentInfo> files;
  final List<String> textTitles;
  final List<String> wifiNetworks;

  int get totalBytes => files.fold(0, (a, f) => a + f.size);
}

typedef ProgressCallback = void Function(int done, int total);

/// Shared encrypted payload layer.
abstract class _SessionBase {
  _SessionBase(this.conn);

  final FrameConnection conn;
  SecureChannel? channel;
  Timer? _keepAlive;
  bool _pumping = false;
  bool canceled = false;
  final Map<int, BytesBuilder> _bytesBuffers = {};
  final Queue<wf.V1Frame> _sharingFrames = Queue();
  final Queue<Completer<wf.V1Frame>> _sharingWaiters = Queue();
  Object? _pumpError;

  /// Whether the peer hung up on purpose with DISCONNECTION. A receiver does
  /// that once it has saved everything, but not when it was canceled.
  bool peerDisconnected = false;
  final Completer<void> _peerClosed = Completer();

  // -- sending ---------------------------------------------------------------

  void sendOffline(ow.OfflineFrame frame) {
    final bytes = frame.writeToBuffer();
    conn.write(channel == null ? bytes : channel!.seal(bytes));
  }

  ow.OfflineFrame _v1(ow.V1Frame_FrameType type, void Function(ow.V1Frame) fill) {
    final v1 = ow.V1Frame()..type = type;
    fill(v1);
    return ow.OfflineFrame()
      ..version = ow.OfflineFrame_Version.V1
      ..v1 = v1;
  }

  void sendSharingFrame(wf.V1Frame v1) {
    final frame = (wf.Frame()
          ..version = wf.Frame_Version.V1
          ..v1 = v1)
        .writeToBuffer();
    sendBytesPayload(frame, Int64(randomPayloadId()));
  }

  void sendBytesPayload(List<int> data, Int64 id) {
    final header = ow.PayloadTransferFrame_PayloadHeader()
      ..id = id
      ..type = ow.PayloadTransferFrame_PayloadHeader_PayloadType.BYTES
      ..totalSize = Int64(data.length)
      ..isSensitive = false;
    sendOffline(_v1(ow.V1Frame_FrameType.PAYLOAD_TRANSFER, (v) {
      v.payloadTransfer = ow.PayloadTransferFrame()
        ..packetType = ow.PayloadTransferFrame_PacketType.DATA
        ..payloadHeader = header
        ..payloadChunk = (ow.PayloadTransferFrame_PayloadChunk()
          ..offset = Int64.ZERO
          ..flags = 0
          ..body = data);
    }));
    sendOffline(_v1(ow.V1Frame_FrameType.PAYLOAD_TRANSFER, (v) {
      v.payloadTransfer = ow.PayloadTransferFrame()
        ..packetType = ow.PayloadTransferFrame_PacketType.DATA
        ..payloadHeader = header
        ..payloadChunk = (ow.PayloadTransferFrame_PayloadChunk()
          ..offset = Int64(data.length)
          ..flags = 1);
    }));
  }

  void sendKeepAlive({bool ack = false}) {
    try {
      sendOffline(_v1(ow.V1Frame_FrameType.KEEP_ALIVE, (v) {
        v.keepAlive = ow.KeepAliveFrame()..ack = ack;
      }));
    } catch (_) {}
  }

  void sendDisconnection() {
    try {
      sendOffline(_v1(ow.V1Frame_FrameType.DISCONNECTION, (v) {
        v.disconnection = ow.DisconnectionFrame();
      }));
    } catch (_) {}
  }

  void sendCancel() {
    try {
      sendSharingFrame(wf.V1Frame()..type = wf.V1Frame_FrameType.CANCEL);
    } catch (_) {}
  }

  ow.OfflineFrame connectionResponseFrame() =>
      _v1(ow.V1Frame_FrameType.CONNECTION_RESPONSE, (v) {
        v.connectionResponse = ow.ConnectionResponseFrame()
          ..status = 0
          ..response = ow.ConnectionResponseFrame_ResponseStatus.ACCEPT
          ..osInfo = (ow.OsInfo()..type = ow.OsInfo_OsType.APPLE);
      });

  wf.V1Frame pairedKeyEncryptionFrame({List<int>? qrHandshake}) {
    final f = wf.PairedKeyEncryptionFrame()
      ..secretIdHash = randomBytes(6)
      ..signedData = randomBytes(72);
    if (qrHandshake != null) f.qrCodeHandshakeData = qrHandshake;
    return wf.V1Frame()
      ..type = wf.V1Frame_FrameType.PAIRED_KEY_ENCRYPTION
      ..pairedKeyEncryption = f;
  }

  wf.V1Frame pairedKeyResultFrame() => wf.V1Frame()
    ..type = wf.V1Frame_FrameType.PAIRED_KEY_RESULT
    ..pairedKeyResult = (wf.PairedKeyResultFrame()
      ..status = wf.PairedKeyResultFrame_Status.UNABLE
      ..osType = se.OSType.MACOS);

  // -- receiving -------------------------------------------------------------

  Future<ow.OfflineFrame> readPlainOffline() async {
    final bytes = await conn.read(timeout: handshakeTimeout);
    return ow.OfflineFrame.fromBuffer(bytes);
  }

  /// Starts decrypting incoming frames in the background and the keep-alive
  /// timer. Sharing frames are queued for [nextSharingFrame].
  void startPump() {
    if (_pumping) return;
    _pumping = true;
    _keepAlive = Timer.periodic(keepAliveInterval, (_) => sendKeepAlive());
    () async {
      try {
        while (true) {
          final raw = await conn.read();
          if (_pumpStopped) return;
          final frame = ow.OfflineFrame.fromBuffer(channel!.open(raw));
          final op = _handleOffline(frame);
          _inFlight = op;
          await op;
          _inFlight = null;
        }
      } catch (e) {
        _pumpError = e;
        if (!_peerClosed.isCompleted) _peerClosed.complete();
        while (_sharingWaiters.isNotEmpty) {
          _sharingWaiters.removeFirst().completeError(e);
        }
        onPumpStopped(e);
      }
    }();
  }

  Future<void> _handleOffline(ow.OfflineFrame frame) async {
    if (!frame.hasV1()) return;
    final v1 = frame.v1;
    switch (v1.type) {
      case ow.V1Frame_FrameType.PAYLOAD_TRANSFER:
        final pt = v1.payloadTransfer;
        if (pt.packetType == ow.PayloadTransferFrame_PacketType.CONTROL) {
          final ev = pt.controlMessage.event;
          if (ev == ow.PayloadTransferFrame_ControlMessage_EventType.PAYLOAD_CANCELED ||
              ev == ow.PayloadTransferFrame_ControlMessage_EventType.PAYLOAD_ERROR) {
            throw PeerCanceledException();
          }
          return;
        }
        final header = pt.payloadHeader;
        if (header.type == ow.PayloadTransferFrame_PayloadHeader_PayloadType.BYTES) {
          _handleBytesChunk(header, pt.payloadChunk);
        } else if (header.type == ow.PayloadTransferFrame_PayloadHeader_PayloadType.FILE) {
          await onFileChunk(header, pt.payloadChunk);
        }
      case ow.V1Frame_FrameType.KEEP_ALIVE:
        if (!v1.keepAlive.ack) sendKeepAlive(ack: true);
      case ow.V1Frame_FrameType.DISCONNECTION:
        peerDisconnected = true;
        throw ConnectionClosedException();
      default:
        break;
    }
  }

  void _handleBytesChunk(
      ow.PayloadTransferFrame_PayloadHeader header, ow.PayloadTransferFrame_PayloadChunk chunk) {
    final id = header.id.toInt();
    if (header.totalSize.toInt() > maxBytesPayload) {
      throw ProtocolException('bytes payload too large');
    }
    if (!_bytesBuffers.containsKey(id) &&
        _bytesBuffers.length >= maxConcurrentBytesPayloads) {
      throw ProtocolException('too many bytes payloads in flight');
    }
    final buf = _bytesBuffers.putIfAbsent(id, BytesBuilder.new);
    if (chunk.offset.toInt() != buf.length) {
      throw ProtocolException('unexpected chunk offset');
    }
    if (chunk.hasBody()) buf.add(chunk.body);
    if (buf.length > maxBytesPayload) throw ProtocolException('bytes payload too large');
    if ((chunk.flags & 1) == 1) {
      _bytesBuffers.remove(id);
      final data = buf.takeBytes();
      if (onBytesPayload(id, data)) return;
      final frame = wf.Frame.fromBuffer(data);
      if (!frame.hasV1()) return;
      if (_sharingWaiters.isNotEmpty) {
        _sharingWaiters.removeFirst().complete(frame.v1);
      } else {
        _sharingFrames.add(frame.v1);
      }
    }
  }

  Future<wf.V1Frame> nextSharingFrame({Duration? timeout}) {
    if (_sharingFrames.isNotEmpty) return Future.value(_sharingFrames.removeFirst());
    if (_pumpError != null) return Future.error(_pumpError!);
    final c = Completer<wf.V1Frame>();
    _sharingWaiters.add(c);
    if (timeout == null) return c.future;
    return c.future.timeout(timeout, onTimeout: () {
      _sharingWaiters.remove(c);
      throw TimeoutException('Timed out waiting for the other device');
    });
  }

  /// Waits for a sharing frame of [type], failing on CANCEL.
  Future<wf.V1Frame> expectSharingFrame(wf.V1Frame_FrameType type, {Duration? timeout}) async {
    while (true) {
      final f = await nextSharingFrame(timeout: timeout);
      if (f.type == wf.V1Frame_FrameType.CANCEL) throw PeerCanceledException();
      if (f.type == type) return f;
    }
  }

  /// Hooks for subclasses.
  Future<void> onFileChunk(
      ow.PayloadTransferFrame_PayloadHeader header, ow.PayloadTransferFrame_PayloadChunk chunk) async {
    throw ProtocolException('unexpected file payload');
  }

  bool onBytesPayload(int id, Uint8List data) => false;

  void onPumpStopped(Object error) {}

  bool _pumpStopped = false;
  Future<void>? _inFlight;

  /// Stops handling incoming frames and waits for the one in progress.
  Future<void> stopPump() async {
    _pumpStopped = true;
    _keepAlive?.cancel();
    try {
      await _inFlight;
    } catch (_) {}
  }

  Future<void> waitForPeerClose(Duration timeout) =>
      _peerClosed.future.timeout(timeout, onTimeout: () {});

  /// Whether the peer sent CANCEL that nothing has read yet, or the pump
  /// stopped because the peer canceled.
  bool get peerCanceled =>
      _pumpError is PeerCanceledException ||
      _sharingFrames.any((f) => f.type == wf.V1Frame_FrameType.CANCEL);

  Future<void> shutdown() async {
    _keepAlive?.cancel();
    await conn.close();
  }
}

class PeerCanceledException implements Exception {
  @override
  String toString() => 'The other device canceled the transfer';
}

class UserCanceledException implements Exception {}

int randomPayloadId() {
  final b = randomBytes(8);
  var v = 0;
  for (var i = 0; i < 8; i++) {
    v = (v << 8) | b[i];
  }
  return v;
}

// ===========================================================================
// Receiving
// ===========================================================================

class _IncomingFile {
  _IncomingFile(this.meta, this.finalPath, this.partPath);
  final wf.FileMetadata meta;
  final String finalPath;
  final String partPath;
  RandomAccessFile? raf;
  int received = 0;
  bool done = false;
}

class InboundSession extends _SessionBase {
  InboundSession(
    super.conn, {
    required this.destinationDirectory,
    required this.askUser,
    this.onRequest,
    this.onProgress,
    this.onConnected,
  });

  final String Function() destinationDirectory;

  /// Asks the user whether to accept. Return true to accept.
  final Future<bool> Function(IncomingRequest request) askUser;
  final void Function(IncomingRequest request)? onRequest;
  final ProgressCallback? onProgress;
  final void Function(String name, DeviceType type)? onConnected;

  final Map<int, _IncomingFile> _files = {};
  final Map<int, wf.TextMetadata> _texts = {};
  final List<ReceivedText> _receivedTexts = [];
  int _totalBytes = 0;
  int _doneBytes = 0;
  Completer<void>? _allDone;

  String remoteName = 'Android device';
  DeviceType remoteType = DeviceType.phone;

  Future<SessionResult> run() async {
    try {
      // 1. Connection request (plaintext offline frame).
      final req = await readPlainOffline();
      if (req.v1.type != ow.V1Frame_FrameType.CONNECTION_REQUEST) {
        throw ProtocolException('expected connection request');
      }
      try {
        final info = EndpointInfo.decode(req.v1.connectionRequest.endpointInfo);
        remoteName = info.name ?? remoteName;
        remoteType = info.deviceType;
      } catch (_) {}
      onConnected?.call(remoteName, remoteType);

      // 2. UKEY2.
      final keys = await ukey2Server(conn, timeout: handshakeTimeout);

      // 3. Connection responses (still plaintext).
      sendOffline(connectionResponseFrame());
      await conn.flush();
      final resp = await readPlainOffline();
      if (resp.v1.type != ow.V1Frame_FrameType.CONNECTION_RESPONSE ||
          resp.v1.connectionResponse.response !=
              ow.ConnectionResponseFrame_ResponseStatus.ACCEPT) {
        throw ProtocolException('the other device did not accept the connection');
      }

      // 4. Encrypted from here on.
      channel = SecureChannel(keys);
      startPump();
      sendSharingFrame(pairedKeyEncryptionFrame());
      await expectSharingFrame(wf.V1Frame_FrameType.PAIRED_KEY_ENCRYPTION,
          timeout: handshakeTimeout);
      sendSharingFrame(pairedKeyResultFrame());
      await expectSharingFrame(wf.V1Frame_FrameType.PAIRED_KEY_RESULT,
          timeout: handshakeTimeout);

      // 5. Introduction.
      final intro = (await expectSharingFrame(wf.V1Frame_FrameType.INTRODUCTION,
              timeout: handshakeTimeout))
          .introduction;
      final request = _prepare(intro, keys.pin);
      onRequest?.call(request);

      if (intro.fileMetadata.isEmpty && intro.textMetadata.isEmpty) {
        _respond(wf.ConnectionResponseFrame_Status.UNSUPPORTED_ATTACHMENT_TYPE);
        await conn.flush();
        await waitForPeerClose(const Duration(seconds: 2));
        return SessionResult(TransferOutcome.unsupported);
      }

      // If the sender gives up while we're asking, stop asking.
      final accepted = await Future.any<bool?>([
        askUser(request),
        _interruption().then((_) => null),
      ]).timeout(userDecisionTimeout, onTimeout: () => false);
      if (accepted == null) throw _interruptionError();
      if (!accepted) {
        _respond(wf.ConnectionResponseFrame_Status.REJECT);
        await conn.flush();
        await waitForPeerClose(const Duration(seconds: 2));
        return SessionResult(TransferOutcome.declinedByUser);
      }

      _openFiles();
      _allDone = Completer();
      _checkDone();
      _respond(wf.ConnectionResponseFrame_Status.ACCEPT);
      await conn.flush();
      onProgress?.call(0, _totalBytes);

      // 6. Receive until every expected payload is complete.
      await Future.any([_allDone!.future, _interruption()]);
      if (!_allDone!.isCompleted) throw _interruptionError();
      sendDisconnection();
      await conn.flush();
      await waitForPeerClose(const Duration(seconds: 2));
      return SessionResult(
        TransferOutcome.completed,
        savedFiles: _files.values.map((f) => f.finalPath).toList(),
        texts: List.of(_receivedTexts),
      );
    } on UserCanceledException {
      sendCancel();
      sendDisconnection();
      await _cleanupPartials();
      return SessionResult(TransferOutcome.canceledByUser);
    } on PeerCanceledException {
      await _cleanupPartials();
      return SessionResult(TransferOutcome.canceledByPeer);
    } on TimeoutException catch (e) {
      await _cleanupPartials();
      return SessionResult(TransferOutcome.timedOut, error: e);
    } catch (e) {
      await _cleanupPartials();
      return SessionResult(TransferOutcome.failed, error: e);
    } finally {
      await stopPump();
      for (final f in _files.values) {
        try {
          await f.raf?.close();
        } catch (_) {}
        f.raf = null;
      }
      await shutdown();
    }
  }

  Future<void>? _interruptionFuture;
  final Completer<void> _localCancel = Completer();
  bool _peerSentCancel = false;

  /// Completes when the local user cancels, the peer sends CANCEL, or the
  /// connection stops.
  Future<void> _interruption() => _interruptionFuture ??= Future.any([
        _localCancel.future,
        _peerClosed.future,
        () async {
          try {
            while (true) {
              final f = await nextSharingFrame();
              if (f.type == wf.V1Frame_FrameType.CANCEL) {
                _peerSentCancel = true;
                return;
              }
            }
          } catch (_) {}
        }(),
      ]);

  Object _interruptionError() {
    if (canceled) return UserCanceledException();
    final e = _pumpError;
    if (_peerSentCancel || e == null || e is PeerCanceledException || e is ConnectionClosedException) {
      return PeerCanceledException();
    }
    return e;
  }

  void cancel() {
    canceled = true;
    if (!_localCancel.isCompleted) _localCancel.complete();
  }

  IncomingRequest _prepare(wf.IntroductionFrame intro, String pin) {
    if (intro.textMetadata.length > maxTextItems) {
      throw ProtocolException('too many text items');
    }
    // Every attachment must have its own payload id, otherwise one entry
    // silently replaces another and the user is shown files that never arrive.
    final ids = <int>{};
    for (final id in [
      ...intro.fileMetadata.map((f) => f.payloadId.toInt()),
      ...intro.textMetadata.map((t) => t.payloadId.toInt()),
    ]) {
      if (!ids.add(id)) throw ProtocolException('duplicate payload id');
    }
    if (intro.fileMetadata.any((f) => f.size.isNegative) ||
        intro.textMetadata.any((t) => t.size.isNegative)) {
      throw ProtocolException('negative attachment size');
    }
    _introFiles = List.of(intro.fileMetadata);
    for (final t in intro.textMetadata) {
      _texts[t.payloadId.toInt()] = t;
      _totalBytes += t.size.toInt();
    }
    final files = <AttachmentInfo>[];
    for (final f in intro.fileMetadata) {
      files.add(AttachmentInfo(
          name: sanitizeFileName(f.name), size: f.size.toInt(), mimeType: f.mimeType));
      _totalBytes += f.size.toInt();
    }
    return IncomingRequest(
      senderName: remoteName,
      deviceType: remoteType,
      pin: pin,
      files: files,
      textTitles: intro.textMetadata.map((t) => t.textTitle).toList(),
      wifiNetworks: intro.wifiCredentialsMetadata.map((w) => w.ssid).toList(),
    );
  }

  void _openFiles() {
    final dir = destinationDirectory();
    Directory(dir).createSync(recursive: true);
    final reserved = <String>{};
    for (final entry in _introFiles) {
      final name = sanitizeFileName(entry.name);
      final finalPath = uniquePath(dir, name, reserved);
      reserved.add(finalPath);
      final partPath = p.join(dir, '.${p.basename(finalPath)}.quickdroppart');
      _files[entry.payloadId.toInt()] = _IncomingFile(entry, finalPath, partPath);
    }
  }

  List<wf.FileMetadata> _introFiles = const [];

  void _respond(wf.ConnectionResponseFrame_Status status) {
    sendSharingFrame(wf.V1Frame()
      ..type = wf.V1Frame_FrameType.RESPONSE
      ..connectionResponse = (wf.ConnectionResponseFrame()..status = status));
  }

  void _checkDone() {
    final filesDone = _files.values.every((f) => f.done);
    final textsDone = _texts.isEmpty;
    if (filesDone && textsDone && !(_allDone?.isCompleted ?? true)) {
      _allDone!.complete();
    }
  }

  @override
  bool onBytesPayload(int id, Uint8List data) {
    if (!_texts.containsKey(id)) return false;
    // Like files, text is only accepted after the user says yes; otherwise a
    // sender could make us store data while the prompt is still showing.
    if (_allDone == null) {
      throw ProtocolException('text payload that was not accepted');
    }
    final meta = _texts.remove(id)!;
    final text = _decodeUtf8(data) ?? String.fromCharCodes(data);
    _receivedTexts.add(ReceivedText(_textKind(meta.type), text));
    _doneBytes += data.length;
    onProgress?.call(_doneBytes, _totalBytes);
    _checkDone();
    return true;
  }

  @override
  Future<void> onFileChunk(ow.PayloadTransferFrame_PayloadHeader header,
      ow.PayloadTransferFrame_PayloadChunk chunk) async {
    final file = _files[header.id.toInt()];
    if (file == null || _allDone == null) {
      throw ProtocolException('file payload that was not accepted');
    }
    if (file.done) return;
    if (chunk.offset.toInt() != file.received) {
      throw ProtocolException('unexpected file chunk offset');
    }
    file.raf ??= await File(file.partPath).open(mode: FileMode.write);
    if (chunk.hasBody() && chunk.body.isNotEmpty) {
      if (file.received + chunk.body.length > file.meta.size.toInt()) {
        throw ProtocolException('file is larger than announced');
      }
      await file.raf!.writeFrom(chunk.body);
      file.received += chunk.body.length;
      _doneBytes += chunk.body.length;
      onProgress?.call(_doneBytes, _totalBytes);
    }
    if ((chunk.flags & 1) == 1) {
      // A "last chunk" flag before all announced bytes arrived means the file
      // is truncated; never present it as a finished download.
      if (file.received != file.meta.size.toInt()) {
        throw ProtocolException('file is smaller than announced');
      }
      await file.raf!.close();
      file.raf = null;
      await File(file.partPath).rename(file.finalPath);
      file.done = true;
      _checkDone();
    }
  }

  Future<void> _cleanupPartials() async {
    await stopPump();
    for (final f in _files.values) {
      if (f.done) continue;
      try {
        await f.raf?.close();
      } catch (_) {}
      f.raf = null;
      try {
        final part = File(f.partPath);
        if (await part.exists()) await part.delete();
      } catch (_) {}
    }
  }
}

String? _decodeUtf8(List<int> data) {
  try {
    return const Utf8Decoder().convert(data);
  } catch (_) {
    return null;
  }
}

TextKind _textKind(wf.TextMetadata_Type t) => switch (t) {
      wf.TextMetadata_Type.URL => TextKind.url,
      wf.TextMetadata_Type.ADDRESS => TextKind.address,
      wf.TextMetadata_Type.PHONE_NUMBER => TextKind.phoneNumber,
      _ => TextKind.text,
    };

/// Makes a remote-supplied file name safe to use inside the destination folder.
String sanitizeFileName(String raw) {
  var name = raw.replaceAll('\\', '/').split('/').last;
  name = name.replaceAll(RegExp(r'[\x00-\x1f\x7f:]'), '_').trim();
  while (name.startsWith('.')) {
    name = name.substring(1);
  }
  if (name.isEmpty) name = 'File';
  // Limit by UTF-8 bytes (what the file system counts), not UTF-16 units:
  // 200 CJK characters are 600 bytes and would fail with ENAMETOOLONG.
  if (utf8.encode(name).length > maxFileNameBytes) {
    var ext = p.extension(name);
    // Keep only a plausible extension; a very long one (".aaaa…") would
    // leave no room for the rest of the name.
    if (utf8.encode(ext).length > 16) ext = '';
    final stem = name.substring(0, name.length - ext.length);
    final room = maxFileNameBytes - utf8.encode(ext).length;
    name = utf8.decode(truncateUtf8(stem, room)) + ext;
  }
  return name;
}

/// Returns a path in [dir] for [name] that does not exist yet, adding " 2",
/// " 3"… before the extension like Finder does.
String uniquePath(String dir, String name, [Set<String> reserved = const {}]) {
  final base = p.basenameWithoutExtension(name);
  final ext = p.extension(name);
  var candidate = p.join(dir, name);
  var n = 2;
  while (File(candidate).existsSync() ||
      Directory(candidate).existsSync() ||
      reserved.contains(candidate)) {
    candidate = p.join(dir, '$base $n$ext');
    n++;
  }
  return candidate;
}

// ===========================================================================
// Sending
// ===========================================================================

class OutgoingFile {
  OutgoingFile({required this.path, required this.name, required this.size, required this.mimeType});
  final String path;
  final String name;
  final int size;
  final String mimeType;
}

class OutboundSession extends _SessionBase {
  OutboundSession(
    super.conn, {
    required this.localInfo,
    required this.localEndpointId,
    required this.files,
    this.qr,
    this.onPin,
    this.onAwaitingAcceptance,
    this.onProgress,
  });

  final EndpointInfo localInfo;
  final String localEndpointId;
  final List<OutgoingFile> files;
  final QrCodeSession? qr;
  final void Function(String pin)? onPin;
  final void Function()? onAwaitingAcceptance;
  final ProgressCallback? onProgress;
  final Completer<void> _localCancel = Completer();

  void cancel() {
    canceled = true;
    if (!_localCancel.isCompleted) _localCancel.complete();
  }

  Future<T> _orCancel<T>(Future<T> f) async {
    final r = await Future.any<Object?>([
      f,
      _localCancel.future.then((_) => _cancelSentinel),
    ]);
    if (identical(r, _cancelSentinel)) throw UserCanceledException();
    return r as T;
  }

  static final Object _cancelSentinel = Object();

  Future<SessionResult> run() async {
    try {
      final info = localInfo.encode();
      sendOffline(_v1(ow.V1Frame_FrameType.CONNECTION_REQUEST, (v) {
        v.connectionRequest = ow.ConnectionRequestFrame()
          ..endpointId = localEndpointId
          ..endpointName = localInfo.name ?? 'Mac'
          ..endpointInfo = info
          ..nonce = randomBytes(4).fold<int>(0, (a, b) => (a << 8) | b) & 0x7fffffff
          ..mediums.add(ow.ConnectionRequestFrame_Medium.WIFI_LAN)
          ..keepAliveIntervalMillis = keepAliveInterval.inMilliseconds
          ..keepAliveTimeoutMillis = 30000;
      }));
      await conn.flush();

      final keys = await _orCancel(ukey2Client(conn, timeout: handshakeTimeout));
      onPin?.call(keys.pin);

      final resp = await _orCancel(readPlainOffline());
      if (resp.v1.type != ow.V1Frame_FrameType.CONNECTION_RESPONSE ||
          resp.v1.connectionResponse.response !=
              ow.ConnectionResponseFrame_ResponseStatus.ACCEPT) {
        return SessionResult(TransferOutcome.rejectedByPeer);
      }
      sendOffline(connectionResponseFrame());
      await conn.flush();

      channel = SecureChannel(keys);
      startPump();
      sendSharingFrame(pairedKeyEncryptionFrame(
          qrHandshake: qr?.handshakeSignature(keys.authKey)));
      await _orCancel(expectSharingFrame(wf.V1Frame_FrameType.PAIRED_KEY_ENCRYPTION,
          timeout: handshakeTimeout));
      sendSharingFrame(pairedKeyResultFrame());
      await _orCancel(expectSharingFrame(wf.V1Frame_FrameType.PAIRED_KEY_RESULT,
          timeout: handshakeTimeout));

      // Introduction.
      final payloadIds = <OutgoingFile, Int64>{};
      final intro = wf.IntroductionFrame()
        ..useCase = wf.IntroductionFrame_SharingUseCase.NEARBY_SHARE
        ..startTransfer = true;
      for (final f in files) {
        final id = Int64(randomPayloadId());
        payloadIds[f] = id;
        intro.fileMetadata.add(wf.FileMetadata()
          ..name = f.name
          ..size = Int64(f.size)
          ..payloadId = id
          ..id = Int64(randomPayloadId())
          ..mimeType = f.mimeType
          ..type = _fileType(f.mimeType));
      }
      sendSharingFrame(wf.V1Frame()
        ..type = wf.V1Frame_FrameType.INTRODUCTION
        ..introduction = intro);
      await conn.flush();
      onAwaitingAcceptance?.call();

      final response = await _orCancel(
          expectSharingFrame(wf.V1Frame_FrameType.RESPONSE, timeout: userDecisionTimeout));
      switch (response.connectionResponse.status) {
        case wf.ConnectionResponseFrame_Status.ACCEPT:
          break;
        case wf.ConnectionResponseFrame_Status.NOT_ENOUGH_SPACE:
          return SessionResult(TransferOutcome.notEnoughSpace);
        case wf.ConnectionResponseFrame_Status.UNSUPPORTED_ATTACHMENT_TYPE:
          return SessionResult(TransferOutcome.unsupported);
        case wf.ConnectionResponseFrame_Status.TIMED_OUT:
          return SessionResult(TransferOutcome.timedOut);
        default:
          return SessionResult(TransferOutcome.rejectedByPeer);
      }

      // Send files.
      final total = files.fold<int>(0, (a, f) => a + f.size);
      var done = 0;
      onProgress?.call(0, total);
      for (final f in files) {
        final id = payloadIds[f]!;
        final header = ow.PayloadTransferFrame_PayloadHeader()
          ..id = id
          ..type = ow.PayloadTransferFrame_PayloadHeader_PayloadType.FILE
          ..totalSize = Int64(f.size)
          ..fileName = f.name
          ..isSensitive = false;
        final raf = await File(f.path).open();
        try {
          var offset = 0;
          while (offset < f.size) {
            if (canceled) throw UserCanceledException();
            if (peerCanceled) throw PeerCanceledException();
            if (_pumpError != null) throw _pumpError!;
            // Never read past the announced size: if the file grew after it
            // was chosen, the receiver would reject the extra bytes.
            final chunk = await raf.read(math.min(fileChunkSize, f.size - offset));
            if (chunk.isEmpty) throw ProtocolException('${f.name} changed while sending');
            sendOffline(_v1(ow.V1Frame_FrameType.PAYLOAD_TRANSFER, (v) {
              v.payloadTransfer = ow.PayloadTransferFrame()
                ..packetType = ow.PayloadTransferFrame_PacketType.DATA
                ..payloadHeader = header
                ..payloadChunk = (ow.PayloadTransferFrame_PayloadChunk()
                  ..offset = Int64(offset)
                  ..flags = 0
                  ..body = chunk);
            }));
            await conn.flush();
            offset += chunk.length;
            done += chunk.length;
            onProgress?.call(done, total);
          }
          sendOffline(_v1(ow.V1Frame_FrameType.PAYLOAD_TRANSFER, (v) {
            v.payloadTransfer = ow.PayloadTransferFrame()
              ..packetType = ow.PayloadTransferFrame_PacketType.DATA
              ..payloadHeader = header
              ..payloadChunk = (ow.PayloadTransferFrame_PayloadChunk()
                ..offset = Int64(offset)
                ..flags = 1);
          }));
          await conn.flush();
        } finally {
          await raf.close();
        }
      }
      // Give the receiver time to finish writing, then hang up.
      final hungUp = await Future.any<bool>([
        waitForPeerClose(const Duration(seconds: 10)).then((_) => true),
        _localCancel.future.then((_) => false),
      ]);
      if (!hungUp && !peerDisconnected) {
        // Canceled while the receiver was still saving. If it finishes before
        // the CANCEL reaches it, the files are there: report what happened.
        sendCancel();
        try {
          await conn.flush();
        } catch (_) {}
        await waitForPeerClose(const Duration(seconds: 2));
        if (!peerDisconnected || peerCanceled) {
          return SessionResult(TransferOutcome.canceledByUser);
        }
      }
      // Every byte went out, but the receiver may have canceled before it
      // finished saving them.
      if (peerCanceled) throw PeerCanceledException();
      sendDisconnection();
      return SessionResult(TransferOutcome.completed);
    } on UserCanceledException {
      sendCancel();
      sendDisconnection();
      return SessionResult(TransferOutcome.canceledByUser);
    } on PeerCanceledException {
      return SessionResult(TransferOutcome.canceledByPeer);
    } on TimeoutException catch (e) {
      return SessionResult(TransferOutcome.timedOut, error: e);
    } catch (e) {
      return SessionResult(TransferOutcome.failed, error: e);
    } finally {
      await shutdown();
    }
  }
}

wf.FileMetadata_Type _fileType(String mime) {
  if (mime.startsWith('image/')) return wf.FileMetadata_Type.IMAGE;
  if (mime.startsWith('video/')) return wf.FileMetadata_Type.VIDEO;
  if (mime.startsWith('audio/')) return wf.FileMetadata_Type.AUDIO;
  if (mime == 'application/vnd.android.package-archive') {
    return wf.FileMetadata_Type.ANDROID_APP;
  }
  return wf.FileMetadata_Type.UNKNOWN;
}
