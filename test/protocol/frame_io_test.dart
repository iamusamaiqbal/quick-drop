import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:quick_drop/src/protocol/frame_io.dart';

void main() {
  test('frames written during a flush are sent, in order', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final accepted = server.first;
    final sender = FrameConnection(
        await Socket.connect(InternetAddress.loopbackIPv4, server.port));
    final receiver = FrameConnection(await accepted);
    addTearDown(() async {
      await sender.close();
      await receiver.close();
    });

    sender.write(Uint8List(4 * 1024 * 1024));
    final flushing = sender.flush();
    // The socket itself throws if it is written to at this point.
    sender.write([1]);
    sender.write([2]);
    const limit = Duration(seconds: 10);
    expect((await receiver.read(timeout: limit)).length, 4 * 1024 * 1024);
    await flushing;
    sender.write([3]);
    await sender.flush();

    expect(await receiver.read(timeout: limit), [1]);
    expect(await receiver.read(timeout: limit), [2]);
    expect(await receiver.read(timeout: limit), [3]);
  });

  test('frames written during a flush still go out when closing', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final accepted = server.first;
    final sender = FrameConnection(
        await Socket.connect(InternetAddress.loopbackIPv4, server.port));
    final receiver = FrameConnection(await accepted);
    addTearDown(() async {
      await receiver.close();
      await server.close();
    });

    sender.write(Uint8List(4 * 1024 * 1024));
    final flushing = sender.flush();
    sender.write([9]);
    final closing = sender.close();
    const limit = Duration(seconds: 10);
    expect((await receiver.read(timeout: limit)).length, 4 * 1024 * 1024);
    expect(await receiver.read(timeout: limit), [9]);
    await flushing;
    await closing;
  });
}
