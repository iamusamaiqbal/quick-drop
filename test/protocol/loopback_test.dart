import 'dart:async';
import 'dart:io';

import 'package:quick_drop/src/protocol/crypto.dart';
import 'package:quick_drop/src/protocol/endpoint_info.dart';
import 'package:quick_drop/src/protocol/frame_io.dart';
import 'package:quick_drop/src/protocol/session.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

/// Runs Quick Drop's sender against Quick Drop's receiver over a real localhost socket.
Future<(SessionResult, SessionResult, IncomingRequest?, String?, String?)> runTransfer({
  required List<OutgoingFile> files,
  required Directory dest,
  required Future<bool> Function(IncomingRequest) decide,
  void Function(OutboundSession)? onOutbound,
  void Function(InboundSession)? onInbound,
  ProgressCallback? onSenderProgress,
}) async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  IncomingRequest? seen;
  String? senderPin;
  final inboundDone = Completer<SessionResult>();
  server.listen((s) async {
    final session = InboundSession(
      FrameConnection(s),
      destinationDirectory: () => dest.path,
      askUser: decide,
      onRequest: (r) => seen = r,
    );
    onInbound?.call(session);
    inboundDone.complete(await session.run());
  });

  final socket = await Socket.connect(InternetAddress.loopbackIPv4, server.port);
  final out = OutboundSession(
    FrameConnection(socket),
    localInfo: EndpointInfo(deviceType: DeviceType.phone, name: 'Test Phone'),
    localEndpointId: randomEndpointId(),
    files: files,
    onPin: (pin) => senderPin = pin,
    onProgress: onSenderProgress,
  );
  onOutbound?.call(out);
  final outResult = await out.run().timeout(const Duration(seconds: 30));
  final inResult = await inboundDone.future.timeout(const Duration(seconds: 30));
  await server.close();
  return (outResult, inResult, seen, senderPin, seen?.pin);
}

Future<OutgoingFile> makeFile(Directory dir, String name, int size) async {
  final bytes = randomBytes(size);
  final f = File(p.join(dir.path, name));
  await f.writeAsBytes(bytes);
  return OutgoingFile(path: f.path, name: name, size: size, mimeType: 'application/octet-stream');
}

void main() {
  late Directory src;
  late Directory dest;
  setUp(() async {
    src = await Directory.systemTemp.createTemp('quickdrop_src');
    dest = await Directory.systemTemp.createTemp('quickdrop_dest');
  });
  tearDown(() async {
    await src.delete(recursive: true);
    await dest.delete(recursive: true);
  });

  test('sends and receives files intact, PINs match', () async {
    final files = [
      await makeFile(src, 'photo.jpg', 3 * 1024 * 1024 + 123),
      await makeFile(src, 'notes.txt', 10),
      await makeFile(src, 'empty.bin', 0),
    ];
    final (out, inn, req, senderPin, receiverPin) =
        await runTransfer(files: files, dest: dest, decide: (_) async => true);
    expect(out.outcome, TransferOutcome.completed, reason: '${out.error}');
    expect(inn.outcome, TransferOutcome.completed, reason: '${inn.error}');
    expect(req!.senderName, 'Test Phone');
    expect(req.files.map((f) => f.name), ['photo.jpg', 'notes.txt', 'empty.bin']);
    expect(senderPin, isNotNull);
    expect(senderPin, receiverPin);
    for (final f in files) {
      final received = File(p.join(dest.path, f.name));
      expect(await received.readAsBytes(), await File(f.path).readAsBytes(), reason: f.name);
    }
    // No partial files left behind.
    expect(dest.listSync().where((e) => e.path.endsWith('.quickdroppart')), isEmpty);
  });

  test('existing files are not overwritten', () async {
    await File(p.join(dest.path, 'a.txt')).writeAsString('original');
    final files = [await makeFile(src, 'a.txt', 100)];
    final (out, inn, _, _, _) = await runTransfer(files: files, dest: dest, decide: (_) async => true);
    expect(inn.outcome, TransferOutcome.completed, reason: '${inn.error}');
    expect(out.outcome, TransferOutcome.completed);
    expect(await File(p.join(dest.path, 'a.txt')).readAsString(), 'original');
    expect(await File(p.join(dest.path, 'a 2.txt')).length(), 100);
  });

  test('a file that grew after it was chosen sends only the announced bytes', () async {
    final chosen = await makeFile(src, 'growing.log', 1000);
    // The file grows by 600 KB between being chosen and being sent.
    await File(chosen.path).writeAsBytes(randomBytes(600 * 1024), mode: FileMode.append);
    final (out, inn, _, _, _) =
        await runTransfer(files: [chosen], dest: dest, decide: (_) async => true);
    expect(out.outcome, TransferOutcome.completed, reason: '${out.error}');
    expect(inn.outcome, TransferOutcome.completed, reason: '${inn.error}');
    final original = await File(chosen.path).readAsBytes();
    expect(await File(p.join(dest.path, 'growing.log')).readAsBytes(), original.sublist(0, 1000));
  });

  test('declining tells the sender', () async {
    final files = [await makeFile(src, 'x.bin', 1000)];
    final (out, inn, _, _, _) = await runTransfer(files: files, dest: dest, decide: (_) async => false);
    expect(inn.outcome, TransferOutcome.declinedByUser);
    expect(out.outcome, TransferOutcome.rejectedByPeer);
    expect(dest.listSync(), isEmpty);
  });

  test('keep-alives during a large send do not break the connection', () async {
    final files = [await makeFile(src, 'big.bin', 40 * 1024 * 1024)];
    late OutboundSession sender;
    Timer? keepAlives;
    final (out, inn, _, _, _) = await runTransfer(
      files: files,
      dest: dest,
      onOutbound: (o) => sender = o,
      decide: (_) async {
        keepAlives = Timer.periodic(
            const Duration(milliseconds: 1), (_) => sender.sendKeepAlive());
        return true;
      },
    ).whenComplete(() => keepAlives?.cancel());
    expect(out.outcome, TransferOutcome.completed, reason: '${out.error}');
    expect(inn.outcome, TransferOutcome.completed, reason: '${inn.error}');
    expect(await File(p.join(dest.path, 'big.bin')).readAsBytes(),
        await File(files.single.path).readAsBytes());
  });

  test('receiver canceling mid-transfer stops the sender and removes partials', () async {
    final files = [await makeFile(src, 'big.bin', 40 * 1024 * 1024)];
    final (out, inn, _, _, _) = await runTransfer(
      files: files,
      dest: dest,
      decide: (_) async => true,
      onInbound: (i) => Timer(const Duration(milliseconds: 300), i.cancel),
    );
    expect(inn.outcome, TransferOutcome.canceledByUser);
    expect(out.outcome, anyOf(TransferOutcome.canceledByPeer, TransferOutcome.failed));
    expect(dest.listSync(), isEmpty);
  });

  test('receiver canceling after the sender sent every byte is reported to the sender',
      () async {
    final files = [await makeFile(src, 'big.bin', 40 * 1024 * 1024)];
    late InboundSession receiver;
    final (out, inn, _, _, _) = await runTransfer(
      files: files,
      dest: dest,
      decide: (_) async => true,
      onInbound: (i) => receiver = i,
      onSenderProgress: (done, total) {
        if (total > 0 && done == total) receiver.cancel();
      },
    );
    // The receiver may still finish first; either way both sides must agree.
    if (inn.outcome == TransferOutcome.completed) {
      expect(out.outcome, TransferOutcome.completed);
    } else {
      expect(inn.outcome, TransferOutcome.canceledByUser);
      expect(out.outcome, TransferOutcome.canceledByPeer, reason: '${out.error}');
      expect(dest.listSync(), isEmpty);
    }
  });

  test('sender canceling mid-transfer is reported and partials are removed', () async {
    final files = [await makeFile(src, 'big.bin', 40 * 1024 * 1024)];
    late OutboundSession sender;
    final (out, inn, _, _, _) = await runTransfer(
      files: files,
      dest: dest,
      decide: (_) async => true,
      onOutbound: (o) => sender = o,
      onSenderProgress: (done, total) {
        if (done >= total ~/ 2) sender.cancel();
      },
    );
    expect(out.outcome, TransferOutcome.canceledByUser);
    expect(inn.outcome, TransferOutcome.canceledByPeer);
    expect(dest.listSync(), isEmpty);
  });

  test('sender canceling after every byte went out: both sides agree', () async {
    final files = [await makeFile(src, 'big.bin', 40 * 1024 * 1024)];
    late OutboundSession sender;
    final (out, inn, _, _, _) = await runTransfer(
      files: files,
      dest: dest,
      decide: (_) async => true,
      onOutbound: (o) => sender = o,
      onSenderProgress: (done, total) {
        if (total > 0 && done == total) sender.cancel();
      },
    );
    if (inn.outcome == TransferOutcome.completed) {
      expect(out.outcome, TransferOutcome.completed);
      expect(await File(p.join(dest.path, 'big.bin')).readAsBytes(),
          await File(files.single.path).readAsBytes());
    } else {
      expect(inn.outcome, TransferOutcome.canceledByPeer);
      expect(out.outcome, TransferOutcome.canceledByUser);
      expect(dest.listSync(), isEmpty);
    }
  });
}
