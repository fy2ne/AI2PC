"""Cross-platform stdlib transports for AI2PC/3.0 (TCP, Unix socket, Windows named pipe)."""

from __future__ import annotations

import asyncio
import ctypes
import os
import select
import socket
import struct
import sys
import time
from typing import Optional

from .wire import MAX_FRAME_BYTES

DEFAULT_TCP_HOST = "127.0.0.1"
DEFAULT_TCP_PORT = 4242
DEFAULT_PIPE_PATH = r"\\.\pipe\AI2PC"


class _Win32NamedPipe:
    """Pure-stdlib Windows Named Pipe client via ctypes (optional pywin32 fallback)."""

    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _OPEN_EXISTING = 3
    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    def __init__(self, pipe_path: str) -> None:
        self._path = pipe_path
        self._handle: Optional[int] = None
        self._pywin32 = None
        self._open()

    def _open(self) -> None:
        if sys.platform != "win32":
            raise OSError(f"Windows named pipes are unsupported on {sys.platform}")
        try:
            k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            k32.CreateFileW.restype = ctypes.c_void_p
            k32.CreateFileW.argtypes = [
                ctypes.c_wchar_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
            ]
            handle = k32.CreateFileW(
                self._path,
                self._GENERIC_READ | self._GENERIC_WRITE,
                0,
                None,
                self._OPEN_EXISTING,
                0,
                None,
            )
            if handle is None or handle == self._INVALID_HANDLE:
                err = ctypes.get_last_error()
                raise ConnectionError(f"Could not open named pipe {self._path} (win32 err={err})")
            self._handle = int(handle)
            return
        except ConnectionError:
            raise
        except Exception:
            # Optional pywin32 fallback if ctypes windll is unavailable.
            try:
                import win32file  # type: ignore[import-not-found]
            except ImportError as exc:
                raise ConnectionError(f"Could not open named pipe {self._path}") from exc
            self._pywin32 = win32file.CreateFile(
                self._path,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )

    def write_all(self, data: bytes) -> None:
        if self._pywin32 is not None:
            import win32file  # type: ignore[import-not-found]

            view = memoryview(data)
            while view:
                _rc, n = win32file.WriteFile(self._pywin32, view.tobytes())
                if n <= 0:
                    raise ConnectionError("Named pipe write failed")
                view = view[n:]
            return

        if self._handle is None:
            raise ConnectionError("Named pipe is closed")
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        written = ctypes.c_uint32(0)
        offset = 0
        total = len(data)
        while offset < total:
            chunk = data[offset:]
            ok = k32.WriteFile(
                ctypes.c_void_p(self._handle),
                chunk,
                len(chunk),
                ctypes.byref(written),
                None,
            )
            if not ok or written.value == 0:
                raise ConnectionError("Named pipe write failed")
            offset += written.value

    def read_exact(self, n: int, deadline: float) -> bytes:
        if self._pywin32 is not None:
            import win32file  # type: ignore[import-not-found]

            chunks = []
            rem = n
            while rem > 0:
                if time.monotonic() > deadline:
                    raise TimeoutError("Timed out reading from named pipe")
                _rc, data = win32file.ReadFile(self._pywin32, rem)
                if not data:
                    raise ConnectionError("Named pipe closed mid-frame")
                chunks.append(data)
                rem -= len(data)
            return b"".join(chunks)

        if self._handle is None:
            raise ConnectionError("Named pipe is closed")
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        chunks = []
        rem = n
        while rem > 0:
            if time.monotonic() > deadline:
                raise TimeoutError("Timed out reading from named pipe")
            if self.available_bytes() == 0:
                time.sleep(0.001)
                continue
            buf = ctypes.create_string_buffer(rem)
            read_n = ctypes.c_uint32(0)
            ok = k32.ReadFile(
                ctypes.c_void_p(self._handle),
                buf,
                rem,
                ctypes.byref(read_n),
                None,
            )
            if not ok or read_n.value == 0:
                raise ConnectionError("Named pipe closed mid-frame")
            chunks.append(buf.raw[: read_n.value])
            rem -= read_n.value
        return b"".join(chunks)

    def available_bytes(self) -> int:
        if self._pywin32 is not None:
            try:
                import win32pipe  # type: ignore[import-not-found]

                _data, avail, _left = win32pipe.PeekNamedPipe(self._pywin32, 0)
                return int(avail)
            except Exception:
                return 0
        if self._handle is None:
            return 0
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        avail = ctypes.c_uint32(0)
        ok = k32.PeekNamedPipe(
            ctypes.c_void_p(self._handle),
            None,
            0,
            None,
            ctypes.byref(avail),
            None,
        )
        return int(avail.value) if ok else 0

    def close(self) -> None:
        if self._pywin32 is not None:
            try:
                self._pywin32.close()
            except Exception:
                pass
            self._pywin32 = None
        if self._handle is not None:
            try:
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(self._handle))  # type: ignore[attr-defined]
            except Exception:
                pass
            self._handle = None


class SyncTransport:
    """Synchronous framed transport supporting TCP, Unix sockets, and Windows named pipes."""

    def __init__(
        self,
        *,
        host: Optional[str] = None,
        port: Optional[int] = None,
        pipe_path: Optional[str] = None,
        unix_path: Optional[str] = None,
        timeout_s: float = 5.0,
    ) -> None:
        self._host = host
        self._port = port
        self._pipe_path = pipe_path
        self._unix_path = unix_path
        self._timeout_s = timeout_s
        self._sock: Optional[socket.socket] = None
        self._pipe: Optional[_Win32NamedPipe] = None

    @property
    def is_connected(self) -> bool:
        return self._sock is not None or self._pipe is not None

    def connect(self) -> None:
        if self.is_connected:
            return
        if self._unix_path is not None:
            if not hasattr(socket, "AF_UNIX"):
                raise OSError("Unix domain sockets are not supported on this platform")
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self._timeout_s)
            s.connect(self._unix_path)
            self._sock = s
            return

        if self._pipe_path is not None and self._host is None and self._port is None:
            if sys.platform == "win32" and self._pipe_path.startswith(r"\\.\pipe\\"):
                self._pipe = _Win32NamedPipe(self._pipe_path)
                return
            if hasattr(socket, "AF_UNIX"):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(self._timeout_s)
                s.connect(self._pipe_path)
                self._sock = s
                return

        host = self._host or DEFAULT_TCP_HOST
        port = self._port or DEFAULT_TCP_PORT
        try:
            self._sock = socket.create_connection((host, port), timeout=self._timeout_s)
            return
        except OSError as tcp_exc:
            if sys.platform == "win32" and self._host is None and self._port is None:
                pipe = self._pipe_path or DEFAULT_PIPE_PATH
                try:
                    self._pipe = _Win32NamedPipe(pipe)
                    return
                except Exception as pipe_exc:
                    raise ConnectionError(
                        f"Could not connect to ai2pcd via TCP {host}:{port} or pipe {pipe}"
                    ) from pipe_exc
            raise ConnectionError(f"Could not connect to ai2pcd at {host}:{port}: {tcp_exc}") from tcp_exc

    def send_frame(self, payload: bytes) -> None:
        if len(payload) > MAX_FRAME_BYTES:
            raise ValueError(f"Frame size {len(payload)} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})")
        framed = struct.pack("<I", len(payload)) + payload
        if self._sock is not None:
            self._sock.sendall(framed)
        elif self._pipe is not None:
            self._pipe.write_all(framed)
        else:
            raise ConnectionError("Transport is not connected")

    def recv_frame(self, timeout_s: Optional[float] = None) -> bytes:
        deadline = time.monotonic() + (self._timeout_s if timeout_s is None else timeout_s)
        header = self._read_exact(4, deadline)
        (length,) = struct.unpack("<I", header)
        if length == 0 or length > MAX_FRAME_BYTES:
            raise ValueError(f"Invalid frame length {length} (max {MAX_FRAME_BYTES})")
        return self._read_exact(length, deadline)

    def has_data(self) -> bool:
        if self._sock is not None:
            r, _, _ = select.select([self._sock], [], [], 0.0)
            return bool(r)
        if self._pipe is not None:
            return self._pipe.available_bytes() >= 4
        return False

    def _read_exact(self, n: int, deadline: float) -> bytes:
        if self._pipe is not None:
            return self._pipe.read_exact(n, deadline)
        if self._sock is None:
            raise ConnectionError("Transport is not connected")
        chunks = []
        rem = n
        while rem > 0:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("Timed out reading from ai2pcd")
            self._sock.settimeout(left)
            try:
                chunk = self._sock.recv(rem)
            except socket.timeout as exc:
                raise TimeoutError("Timed out reading from ai2pcd") from exc
            if not chunk:
                raise ConnectionError("Connection closed by ai2pcd")
            chunks.append(chunk)
            rem -= len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if self._pipe is not None:
            self._pipe.close()
            self._pipe = None


class AsyncTransport:
    """Asyncio framed transport supporting TCP, Unix sockets, and Windows named pipes."""

    def __init__(
        self,
        *,
        host: Optional[str] = None,
        port: Optional[int] = None,
        pipe_path: Optional[str] = None,
        unix_path: Optional[str] = None,
        timeout_s: float = 5.0,
    ) -> None:
        self._host = host
        self._port = port
        self._pipe_path = pipe_path
        self._unix_path = unix_path
        self._timeout_s = timeout_s
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._pipe: Optional[_Win32NamedPipe] = None

    @property
    def is_connected(self) -> bool:
        return self._writer is not None or self._pipe is not None

    async def connect(self) -> None:
        if self.is_connected:
            return
        if self._unix_path is not None:
            if not hasattr(asyncio, "open_unix_connection"):
                raise OSError("Unix domain sockets are not supported on this platform")
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_unix_connection(self._unix_path),
                timeout=self._timeout_s,
            )
            return

        if self._pipe_path is not None and self._host is None and self._port is None:
            if sys.platform == "win32" and self._pipe_path.startswith(r"\\.\pipe\\"):
                self._pipe = await asyncio.to_thread(_Win32NamedPipe, self._pipe_path)
                return
            if hasattr(asyncio, "open_unix_connection") and os.path.exists(self._pipe_path):
                self._reader, self._writer = await asyncio.wait_for(
                    asyncio.open_unix_connection(self._pipe_path),
                    timeout=self._timeout_s,
                )
                return

        host = self._host or DEFAULT_TCP_HOST
        port = self._port or DEFAULT_TCP_PORT
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self._timeout_s,
            )
        except OSError as tcp_exc:
            if sys.platform == "win32" and self._host is None and self._port is None:
                pipe = self._pipe_path or DEFAULT_PIPE_PATH
                try:
                    self._pipe = await asyncio.to_thread(_Win32NamedPipe, pipe)
                    return
                except Exception as pipe_exc:
                    raise ConnectionError(
                        f"Could not connect to ai2pcd via TCP {host}:{port} or pipe {pipe}"
                    ) from pipe_exc
            raise ConnectionError(f"Could not connect to ai2pcd at {host}:{port}: {tcp_exc}") from tcp_exc

    async def send_frame(self, payload: bytes) -> None:
        if len(payload) > MAX_FRAME_BYTES:
            raise ValueError(f"Frame size {len(payload)} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})")
        framed = struct.pack("<I", len(payload)) + payload
        if self._writer is not None:
            self._writer.write(framed)
            await self._writer.drain()
        elif self._pipe is not None:
            await asyncio.to_thread(self._pipe.write_all, framed)
        else:
            raise ConnectionError("Async transport is not connected")

    async def recv_frame(self, timeout_s: Optional[float] = None) -> bytes:
        wait = self._timeout_s if timeout_s is None else timeout_s
        if self._pipe is not None:
            deadline = time.monotonic() + wait

            def _read_pipe_frame() -> bytes:
                assert self._pipe is not None
                hdr = self._pipe.read_exact(4, deadline)
                (length,) = struct.unpack("<I", hdr)
                if length == 0 or length > MAX_FRAME_BYTES:
                    raise ValueError(f"Invalid frame length {length} (max {MAX_FRAME_BYTES})")
                return self._pipe.read_exact(length, deadline)

            return await asyncio.to_thread(_read_pipe_frame)

        if self._reader is None:
            raise ConnectionError("Async transport is not connected")
        try:
            hdr = await asyncio.wait_for(self._reader.readexactly(4), timeout=wait)
            (length,) = struct.unpack("<I", hdr)
            if length == 0 or length > MAX_FRAME_BYTES:
                raise ValueError(f"Invalid frame length {length} (max {MAX_FRAME_BYTES})")
            return await asyncio.wait_for(self._reader.readexactly(length), timeout=wait)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionError("Connection closed by ai2pcd mid-frame") from exc

    async def close(self) -> None:
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
            self._reader = None
        if self._pipe is not None:
            pipe, self._pipe = self._pipe, None
            await asyncio.to_thread(pipe.close)
