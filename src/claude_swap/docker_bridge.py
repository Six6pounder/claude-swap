"""Framed streams over the attached container's stdin/stdout.

This file also runs standalone as the container entry point. The guest only
selects a service number. Addresses and commands are resolved by the host.
Service zero carries data, including an empty frame for end of stream.
"""

import itertools
import socket
import struct
import sys
import threading
from contextlib import suppress

BASE_PORT = 18080
_HEADER = struct.Struct("!IBI")
_CHUNK = 32768
_LIMIT = 48


def background(fn, *args):
    thread = threading.Thread(target=fn, args=args, daemon=True)
    thread.start()
    return thread


class Bridge:
    def __init__(self, reader, writer, services=()):
        self.reader = reader
        self.writer = writer
        self.services = services
        self.streams = {}
        self.lock = threading.Lock()
        self.output = threading.Lock()
        self.ids = itertools.count(1)

    def send(self, channel, data=b"", service=0):
        with self.output:
            self.writer.write(_HEADER.pack(channel, service, len(data)) + data)
            self.writer.flush()

    def attach(self, channel, sock, service=0):
        with self.lock:
            if channel in self.streams or len(self.streams) >= _LIMIT:
                sock.close()
                raise ValueError("Invalid channel or bridge capacity exceeded")
            self.streams[channel] = sock
        if service:
            self.send(channel, service=service)
        background(self.pump, channel, sock)

    def pump(self, channel, sock):
        try:
            while data := sock.recv(_CHUNK):
                self.send(channel, data)
        except (OSError, ValueError):
            pass
        finally:
            self.close(channel)
            with suppress(OSError, ValueError):
                self.send(channel)

    def close(self, channel):
        with self.lock:
            sock = self.streams.pop(channel, None)
        if sock:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()

    def run(self):
        try:
            while header := self.reader.read(_HEADER.size):
                channel, service, size = _HEADER.unpack(header)
                if not channel or size > _CHUNK or service > len(self.services):
                    break
                if service:
                    if size:
                        break
                    local, peer = socket.socketpair()
                    self.attach(channel, local)
                    background(self.services[service - 1], peer)
                elif not size:
                    self.close(channel)
                else:
                    data = self.reader.read(size)
                    if len(data) != size:
                        break
                    with self.lock:
                        sock = self.streams.get(channel)
                    if sock:
                        try:
                            sock.sendall(data)
                        except OSError:
                            self.close(channel)
        except (OSError, ValueError, struct.error):
            pass
        finally:
            with self.lock:
                channels = list(self.streams)
            for channel in channels:
                self.close(channel)

    def accept(self, listener, service):
        while True:
            sock, _ = listener.accept()
            try:
                self.attach(next(self.ids), sock, service)
            except ValueError:
                sock.close()


def guest(count):
    bridge = Bridge(sys.stdin.buffer, sys.stdout.buffer)
    for index in range(count):
        listener = socket.socket()
        listener.bind(("127.0.0.1", BASE_PORT + index))
        listener.listen()
        background(bridge.accept, listener, index + 1)
    sys.stdout.buffer.write(b"ready\n")
    sys.stdout.buffer.flush()
    bridge.run()


if __name__ == "__main__":
    guest(int(sys.argv[1]))
