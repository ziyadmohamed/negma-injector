"""Local test rig: echo server + SSH server (paramiko) behind TLS with SNI capture
(stunnel-like), plain SSH server, and a fake HTTP payload proxy."""
import socket, ssl, threading, sys, os
import paramiko

HERE = os.path.dirname(os.path.abspath(__file__))
SNI_FILE = os.path.join(HERE, "sni_seen.txt")

class SshServer(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ("testuser", "testpass") else paramiko.AUTH_FAILED
    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "direct-tcpip" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        try:
            print("direct-tcpip to", destination, flush=True)
            sock = socket.create_connection(destination, timeout=10)
        except Exception:
            return paramiko.OPEN_FAILED_CONNECT_FAILED
        PENDING[chanid] = sock
        return paramiko.OPEN_SUCCEEDED

def start_pumps(chan, sock):
    def pump():
        try:
            while True:
                data = chan.recv(65536)
                print("chan->sock", data, flush=True)
                if not data:
                    break
                sock.sendall(data)
        except Exception as e:
            print("chan pump error", repr(e), flush=True)
        finally:
            try: sock.shutdown(socket.SHUT_WR)
            except Exception: pass
    def pump_back():
        try:
            while True:
                data = sock.recv(65536)
                print("sock->chan", data, flush=True)
                if not data:
                    break
                chan.sendall(data)
        except Exception as e:
            print("sock pump error", repr(e), flush=True)
        finally:
            try: chan.shutdown_write()
            except Exception: pass
    threading.Thread(target=pump, daemon=True).start()
    threading.Thread(target=pump_back, daemon=True).start()

PENDING = {}

HOST_KEY = paramiko.RSAKey.generate(2048)

def serve_ssh(sock):
    transport = paramiko.Transport(sock)
    transport.add_server_key(HOST_KEY)
    try:
        transport.start_server(server=SshServer())
        while transport.is_active():
            chan = transport.accept(1)
            if chan is not None:
                sock = PENDING.pop(chan.get_id(), None)
                if sock is not None:
                    start_pumps(chan, sock)
            elif not transport.is_active():
                break
    except Exception as e:
        print("ssh server error:", e, flush=True)

def echo_server():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 19001)); srv.listen(5)
    while True:
        conn, _ = srv.accept()
        def handle(c=conn):
            try:
                while True:
                    data = c.recv(65536)
                    if not data: break
                    c.sendall(b"echo:" + data)
            except Exception: pass
            c.close()
        threading.Thread(target=handle, daemon=True).start()

def tls_ssh_server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(HERE, "cert.pem"), os.path.join(HERE, "key.pem"))
    def sni_cb(sslsock, server_name, ctx2):
        with open(SNI_FILE, "w") as f:
            f.write(server_name or "")
        print("SNI seen:", server_name, flush=True)
    ctx.sni_callback = sni_cb
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 19444)); srv.listen(5)
    while True:
        conn, _ = srv.accept()
        def handle(c=conn):
            try:
                tls = ctx.wrap_socket(c, server_side=True)
                serve_ssh(tls)
            except Exception as e:
                print("tls error:", e, flush=True)
        threading.Thread(target=handle, daemon=True).start()

def plain_ssh_server():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 19022)); srv.listen(5)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve_ssh, args=(conn,), daemon=True).start()

def payload_proxy():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 18080)); srv.listen(5)
    while True:
        conn, _ = srv.accept()
        def handle(c=conn):
            try:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(4096)
                    if not chunk: return
                    data += chunk
                first = data.split(b"\r\n")[0].decode(errors="replace")
                print("payload proxy got:", first, flush=True)
                assert first.startswith("CONNECT 127.0.0.1:19022"), first
                upstream = socket.create_connection(("127.0.0.1", 19022), timeout=10)
                c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                def pump(a, b):
                    try:
                        while True:
                            d = a.recv(65536)
                            if not d: break
                            b.sendall(d)
                    except Exception: pass
                threading.Thread(target=pump, args=(c, upstream), daemon=True).start()
                pump(upstream, c)
            except Exception as e:
                print("payload proxy error:", e, flush=True)
        threading.Thread(target=handle, daemon=True).start()

for fn in (echo_server, tls_ssh_server, plain_ssh_server, payload_proxy):
    threading.Thread(target=fn, daemon=True).start()
print("test server ready", flush=True)
threading.Event().wait()
