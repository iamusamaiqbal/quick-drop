// Loopback tests where the sender breaks the protocol on purpose, to check
// that the receiver refuses instead of storing data.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:fixnum/fixnum.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:quick_drop/src/proto/offline_wire_formats.pb.dart' as ow;
import 'package:quick_drop/src/proto/wire_format.pb.dart' as wf;
import 'package:quick_drop/src/protocol/crypto.dart';
import 'package:quick_drop/src/protocol/endpoint_info.dart';
import 'package:quick_drop/src/protocol/frame_io.dart';
import 'package:quick_drop/src/protocol/secure_channel.dart';
import 'package:quick_drop/src/protocol/session.dart';
import 'package:quick_drop/src/protocol/ukey2.dart';

ow.OfflineFrame _offline(ow.V1Frame v1) => ow.OfflineFrame()
  ..version = ow.OfflineFrame_Version.V1
  ..v1 = v1;

/// A sender that does the normal handshake and then runs a custom script.
class ScriptedSender extends OutboundSession {
  ScriptedSender(super.conn)
      : super(
            localInfo: EndpointInfo(deviceType: DeviceType.phone, name: 'Bad Phone'),
            localEndpointId: randomEndpointId(),
            files: const []);

  Future<void> handshake() async {
    sendOffline(_offline(ow.V1Frame()
      ..type = ow.V1Frame_FrameType.CONNECTION_REQUEST
      ..connectionRequest = (ow.ConnectionRequestFrame()
        ..endpointId = localEndpointId
        ..endpointName = 'Bad Phone'
        ..endpointInfo = localInfo.encode())));
    await conn.flush();
    final keys = await ukey2Client(conn, timeout: handshakeTimeout);
    await readPlainOffline();
    sendOffline(connectionResponseFrame());
    await conn.flush();
    channel = SecureChannel(keys);
    startPump();
    sendSharingFrame(pairedKeyEncryptionFrame());
    await expectSharingFrame(wf.V1Frame_FrameType.PAIRED_KEY_ENCRYPTION, timeout: handshakeTimeout);
    sendSharingFrame(pairedKeyResultFrame());
    await expectSharingFrame(wf.V1Frame_FrameType.PAIRED_KEY_RESULT, timeout: handshakeTimeout);
  }

  void introduce(wf.IntroductionFrame intro) => sendSharingFrame(wf.V1Frame()
    ..type = wf.V1Frame_FrameType.INTRODUCTION
    ..introduction = intro);

  /// First chunk of a BYTES payload, without the "last chunk" flag.
  void sendUnfinishedBytes(Int64 id, List<int> body) => sendOffline(_offline(ow.V1Frame()
    ..type = ow.V1Frame_FrameType.PAYLOAD_TRANSFER
    ..payloadTransfer = (ow.PayloadTransferFrame()
      ..packetType = ow.PayloadTransferFrame_PacketType.DATA
      ..payloadHeader = (ow.PayloadTransferFrame_PayloadHeader()
        ..id = id
        ..type = ow.PayloadTransferFrame_PayloadHeader_PayloadType.BYTES
        ..totalSize = Int64(maxBytesPayload))
      ..payloadChunk = (ow.PayloadTransferFrame_PayloadChunk()
        ..offset = Int64.ZERO
        ..flags = 0
        ..body = body))));

  void sendFileChunk(Int64 id, int size, int offset, List<int> body, {bool last = false}) =>
      sendOffline(_offline(ow.V1Frame()
        ..type = ow.V1Frame_FrameType.PAYLOAD_TRANSFER
        ..payloadTransfer = (ow.PayloadTransferFrame()
          ..packetType = ow.PayloadTransferFrame_PacketType.DATA
          ..payloadHeader = (ow.PayloadTransferFrame_PayloadHeader()
            ..id = id
            ..type = ow.PayloadTransferFrame_PayloadHeader_PayloadType.FILE
            ..totalSize = Int64(size))
          ..payloadChunk = (ow.PayloadTransferFrame_PayloadChunk()
            ..offset = Int64(offset)
            ..flags = last ? 1 : 0
            ..body = body))));
}

wf.TextMetadata _text(int id) => wf.TextMetadata()
  ..textTitle = 'note $id'
  ..type = wf.TextMetadata_Type.TEXT
  ..payloadId = Int64(id)
  ..size = Int64(5);

/// The receiver failed with a ProtocolException whose message contains [text].
Matcher failedWith(String text) => isA<SessionResult>()
    .having((r) => r.outcome, 'outcome', TransferOutcome.failed)
    .having((r) => r.error, 'error',
        isA<ProtocolException>().having((e) => e.message, 'message', contains(text)));

wf.FileMetadata _file(int id, int size) => wf.FileMetadata()
  ..name = 'f$id.bin'
  ..size = Int64(size)
  ..payloadId = Int64(id);

/// Runs a receiver against a [ScriptedSender] and returns the receiver's result.
Future<SessionResult> runAgainst(
  Directory dest,
  Future<void> Function(ScriptedSender s) script, {
  required Future<bool> Function(IncomingRequest) decide,
}) async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final inbound = Completer<SessionResult>();
  server.listen((sock) async {
    final session = InboundSession(FrameConnection(sock),
        destinationDirectory: () => dest.path, askUser: decide);
    inbound.complete(await session.run());
  });
  final sender = ScriptedSender(FrameConnection(
      await Socket.connect(InternetAddress.loopbackIPv4, server.port)));
  try {
    await sender.handshake();
    await script(sender);
    await sender.conn.flush();
    await sender.waitForPeerClose(const Duration(seconds: 5));
  } catch (_) {
    // The receiver hanging up on us is the expected outcome here.
  } finally {
    await sender.shutdown();
  }
  final result = await inbound.future.timeout(const Duration(seconds: 20));
  await server.close();
  return result;
}

void main() {
  late Directory dest;
  setUp(() async => dest = await Directory.systemTemp.createTemp('quickdrop_bad'));
  tearDown(() async => dest.delete(recursive: true));

  test('text sent before the user accepts ends the session', () async {
    final asked = Completer<void>();
    final result = await runAgainst(dest, (s) async {
      s.introduce(wf.IntroductionFrame()..textMetadata.add(_text(7)));
      await s.conn.flush();
      // Push the text while the receiver is asking the user.
      await asked.future.timeout(const Duration(seconds: 10));
      s.sendBytesPayload(utf8.encode('hello'), Int64(7));
    }, decide: (_) {
      if (!asked.isCompleted) asked.complete();
      return Completer<bool>().future; // the user never answers
    });
    expect(result, failedWith('text payload that was not accepted'));
    expect(asked.isCompleted, isTrue, reason: 'the prompt was showing');
    expect(result.texts, isEmpty);
  });

  test('an introduction with too many text items is refused before asking', () async {
    var asked = false;
    final result = await runAgainst(dest, (s) async {
      s.introduce(wf.IntroductionFrame()
        ..textMetadata.addAll([for (var i = 1; i <= maxTextItems + 1; i++) _text(i)]));
    }, decide: (_) async {
      asked = true;
      return true;
    });
    expect(result, failedWith('too many text items'));
    expect(asked, isFalse);
  });

  test('an introduction reusing a payload id is refused before asking', () async {
    var asked = false;
    final result = await runAgainst(dest, (s) async {
      s.introduce(wf.IntroductionFrame()
        ..fileMetadata.add(_file(5, 10))
        ..textMetadata.add(_text(5)));
    }, decide: (_) async {
      asked = true;
      return true;
    });
    expect(result, failedWith('duplicate payload id'));
    expect(asked, isFalse);
  });

  test('an introduction with a negative size is refused before asking', () async {
    var asked = false;
    final result = await runAgainst(dest, (s) async {
      s.introduce(wf.IntroductionFrame()..fileMetadata.add(_file(9, -5)));
    }, decide: (_) async {
      asked = true;
      return true;
    });
    expect(result, failedWith('negative attachment size'));
    expect(asked, isFalse);
  });

  test('more than $maxConcurrentBytesPayloads unfinished byte payloads end the session', () async {
    final result = await runAgainst(dest, (s) async {
      for (var i = 0; i <= maxConcurrentBytesPayloads; i++) {
        s.sendUnfinishedBytes(Int64(1000 + i), randomBytes(1024));
      }
    }, decide: (_) async => true);
    expect(result, failedWith('too many bytes payloads in flight'));
  });

  test('a last-chunk flag before all announced bytes fails and removes the partial file', () async {
    final id = Int64(42);
    final result = await runAgainst(dest, (s) async {
      s.introduce(wf.IntroductionFrame()
        ..fileMetadata.add(wf.FileMetadata()
          ..name = 'short.bin'
          ..size = Int64(1000)
          ..payloadId = id));
      await s.expectSharingFrame(wf.V1Frame_FrameType.RESPONSE, timeout: handshakeTimeout);
      s.sendFileChunk(id, 1000, 0, randomBytes(500));
      s.sendFileChunk(id, 1000, 500, const [], last: true); // 500 bytes short
    }, decide: (_) async => true);
    expect(result, failedWith('file is smaller than announced'));
    expect(dest.listSync(), isEmpty, reason: 'no short.bin and no .quickdroppart left');
  });
}
