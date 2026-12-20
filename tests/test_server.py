"""Offline tests: no Bridge needed. A fake IMAP connection returns responses in
the shapes imaplib gives for Proton Mail Bridge."""

from __future__ import annotations

import contextlib
from email.message import EmailMessage

import pytest

from protonmail_mcp import server as s

CFG = s.Config(user="user@example.com")


def _make_cert(dirpath, name):
    """A throwaway self-signed certificate, like Bridge's."""
    import shutil
    import subprocess

    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl not installed")
    cert, key = dirpath / f"{name}.pem", dirpath / f"{name}.key"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
         "-days", "2", "-subj", "/CN=127.0.0.1"],
        check=True, capture_output=True,
    )
    return cert, key


@pytest.fixture(scope="session")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("certs")
    return {"bridge": _make_cert(d, "bridge"), "impostor": _make_cert(d, "impostor")}


@pytest.fixture
def base_env(certs):
    return {"PROTON_BRIDGE_USER": "user@example.com", "PROTON_BRIDGE_CERT_FILE": str(certs["bridge"][0])}


# ---------------------------------------------------------------- config


def test_config_requires_user():
    with pytest.raises(s.ConfigError):
        s.Config.from_env({})


def test_config_refuses_non_loopback_host(base_env):
    with pytest.raises(s.ConfigError):
        s.Config.from_env({**base_env, "PROTON_BRIDGE_HOST": "10.0.0.5"})
    with pytest.raises(s.ConfigError):
        s.Config.from_env({**base_env, "PROTON_BRIDGE_HOST": "evil.example.com"})


def test_config_requires_bridge_certificate(tmp_path):
    with pytest.raises(s.ConfigError, match="PROTON_BRIDGE_CERT_FILE"):
        s.Config.from_env({"PROTON_BRIDGE_USER": "user@example.com"})
    with pytest.raises(s.ConfigError):
        s.Config.from_env({"PROTON_BRIDGE_USER": "user@example.com",
                           "PROTON_BRIDGE_CERT_FILE": str(tmp_path / "missing.pem")})
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate")
    with pytest.raises(s.ConfigError, match="no certificate"):
        s.Config.from_env({"PROTON_BRIDGE_USER": "user@example.com", "PROTON_BRIDGE_CERT_FILE": str(junk)})


def test_config_loads_pin(base_env):
    cfg = s.Config.from_env(base_env)
    assert len(cfg.cert_pins) == 1 and len(next(iter(cfg.cert_pins))) == 64


def test_config_defaults_are_read_only(base_env):
    cfg = s.Config.from_env(base_env)
    assert (cfg.host, cfg.imap_port, cfg.smtp_port, cfg.security) == ("127.0.0.1", 1143, 1025, "starttls")
    assert not cfg.enable_send and not cfg.enable_drafts


def test_config_flags_and_allowlist(base_env):
    cfg = s.Config.from_env({
        **base_env,
        "PROTON_MCP_ENABLE_SEND": "1",
        "PROTON_MCP_SEND_ALLOWLIST": "boss@corp.com, @example.org",
    })
    assert cfg.enable_send
    assert s.allowed("Boss@corp.com", cfg.send_allowlist)
    assert s.allowed("friend@example.org", cfg.send_allowlist)
    assert not s.allowed("x@evil.com", cfg.send_allowlist)
    assert not s.allowed("x@notexample.org", cfg.send_allowlist)


# ---------------------------------------------------------------- IMAP encoding


@pytest.mark.parametrize("name", ["INBOX", "Folders/Receipts 2026", "Labels/Café", "Labels/日本", "A&B", "😀 fun"])
def test_utf7_roundtrip(name):
    enc = s.imap_utf7_encode(name)
    assert enc.isascii()
    assert s.imap_utf7_decode(enc) == name


def test_utf7_known_value():
    assert s.imap_utf7_encode("Entwürfe") == "Entw&APw-rfe"
    assert s.imap_utf7_encode("A&B") == "A&-B"


def test_quote_blocks_injection():
    assert s.quote('a"b\\c') == '"a\\"b\\\\c"'
    with pytest.raises(ValueError):
        s.quote("x\r\nA001 DELETE INBOX")


def test_parse_list_response():
    data = [
        b'(\\HasNoChildren) "/" "INBOX"',
        b'(\\HasNoChildren \\Sent) "/" "Sent"',
        b'(\\Noselect \\HasChildren) "/" "Labels"',
        b'(\\HasNoChildren) "/" "Labels/Caf&AOk-"',
        (b'(\\HasNoChildren) "/" {15}', b"Folders/Receipt"),
        b'(\\HasNoChildren \\All) "/" "All Mail"',
    ]
    folders = s.parse_list_response(data)
    names = [f["name"] for f in folders]
    assert names == ["INBOX", "Sent", "Labels", "Labels/Café", "Folders/Receipt", "All Mail"]
    assert folders[2]["selectable"] is False


def test_build_search():
    crit, lit = s.build_search(sender="news@example.ch", since="2026-12-01", unread_only=True)
    assert crit == ["FROM", '"news@example.ch"', "SINCE", "01-Dec-2026", "UNSEEN"]
    assert lit is None
    assert s.build_search() == (["ALL"], None)


def test_build_search_utf8_term_goes_last_as_literal():
    crit, lit = s.build_search(subject="Kaffee im Café", sender="news@example.ch")
    assert crit[:2] == ["CHARSET", "UTF-8"]
    assert crit[-1] == "SUBJECT"
    assert lit == "Kaffee im Café".encode()
    with pytest.raises(ValueError):
        s.build_search(subject="Café", text="Crème")


def test_bad_date():
    with pytest.raises(ValueError):
        s.build_search(since="20/12/2026")


# ---------------------------------------------------------------- bodies


def test_html_to_text():
    html = ("<html><head><style>p{color:red}</style></head><body><p>Hi&nbsp;Sam,</p>"
            "<p>Your table is booked for <b>Tuesday</b>.</p><ul><li>Bring ID</li></ul>"
            '<a href="https://news.example.ch/x">Details</a><script>alert(1)</script></body></html>')
    text = s.html_to_text(html)
    assert "Hi Sam," in text
    assert "Your table is booked for Tuesday." in text
    assert "- Bring ID" in text
    assert "Details (https://news.example.ch/x)" in text
    assert "alert" not in text and "color" not in text


def _mail(html_only=False, attach=False) -> bytes:
    m = EmailMessage()
    m["From"] = "Newsletter <news@example.ch>"
    m["To"] = "user@example.com"
    m["Subject"] = "=?utf-8?q?Caf=C3=A9_opening?="
    m["Date"] = "Sat, 19 Dec 2026 10:00:00 +0100"
    m["Message-ID"] = "<abc@example.ch>"
    if html_only:
        m.set_content("<p>Hello <b>there</b></p>", subtype="html")
    else:
        m.set_content("Hello there")
        m.add_alternative("<p>Hello <b>there</b></p>", subtype="html")
    if attach:
        m.add_attachment(b"%PDF-1.4 fake", maintype="application", subtype="pdf", filename="invoice.pdf")
    return m.as_bytes()


# ---------------------------------------------------------------- fake Bridge


class FakeIMAP:
    def __init__(self, messages: dict[int, bytes], flags: dict[int, str] | None = None):
        self.messages = messages
        self.flags = flags or {}
        self.literal = None
        self.commands: list[tuple] = []
        self.readonly_selects: list[str] = []
        self.appended: list[tuple] = []

    def select(self, mailbox, readonly=False):
        assert readonly, "reading must use EXAMINE"
        self.readonly_selects.append(mailbox)
        if mailbox == '"Nope"':
            return "NO", [b"no such folder"]
        return "OK", [str(len(self.messages)).encode()]

    def uid(self, command, *args):
        self.commands.append((command, args, self.literal))
        self.literal = None
        if command == "SEARCH":
            return "OK", [" ".join(str(u) for u in sorted(self.messages)).encode()]
        if command == "FETCH":
            uid_set, query = args
            out: list = []
            for u in [int(x) for x in uid_set.split(",")]:
                if u not in self.messages:
                    continue
                raw = self.messages[u]
                f = self.flags.get(u, "")
                if "HEADER.FIELDS" in query:
                    header = raw.split(b"\n\n", 1)[0] + b"\n\n"
                    # Bridge-style: some items before the literal, FLAGS after it
                    out.append((f"{u} (UID {u} RFC822.SIZE {len(raw)} BODY[HEADER.FIELDS (FROM)] {{{len(header)}}}".encode(), header))
                    out.append(f" FLAGS ({f}))".encode())
                else:
                    out.append((f"{u} (UID {u} FLAGS ({f}) BODY[] {{{len(raw)}}}".encode(), raw))
                    out.append(b")")
            return "OK", out
        raise AssertionError(command)

    def list(self):
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren \\All) "/" "All Mail"']

    def status(self, mailbox, items):
        return "OK", [f'{mailbox} (MESSAGES 3 UNSEEN 1)'.encode()]

    def append(self, mailbox, flags, date_time, message):
        self.appended.append((mailbox, flags, message))
        return "OK", [b"APPEND completed"]


@pytest.fixture
def fake(monkeypatch):
    conn = FakeIMAP({1: _mail(), 2: _mail(html_only=True), 3: _mail(attach=True)}, {1: "\\Seen", 3: "\\Flagged"})

    @contextlib.contextmanager
    def session(cfg):
        yield conn

    monkeypatch.setattr(s, "imap_session", session)
    return conn


def test_search_newest_first_and_headers(fake):
    out = s.do_search(CFG, "INBOX", sender="news@example.ch", limit=2)
    assert out["total_matches"] == 3 and out["returned"] == 2
    assert [m["uid"] for m in out["messages"]] == [3, 2]
    first = out["messages"][0]
    assert first["subject"] == "Café opening"
    assert first["from"] == "Newsletter <news@example.ch>"
    assert first["flagged"] is True and first["unread"] is True
    assert fake.readonly_selects == ['"INBOX"']
    assert "BODY.PEEK" in fake.commands[1][1][1]


def test_search_passes_utf8_literal(fake):
    s.do_search(CFG, "All Mail", subject="Café")
    cmd, args, literal = fake.commands[0]
    assert args[:2] == ("CHARSET", "UTF-8") and literal == "Café".encode()
    assert fake.readonly_selects == ['"All Mail"']


def test_read_plain_and_attachments(fake):
    out = s.do_read(CFG, 3)
    assert out["body"] == "Hello there"
    assert out["body_format"] == "plain"
    assert out["attachments"] == [{"filename": "invoice.pdf", "content_type": "application/pdf", "size_kb": 0.0}]
    assert out["message_id"] == "<abc@example.ch>"
    assert "BODY.PEEK[]" in fake.commands[0][1][1]


def test_read_html_only(fake):
    out = s.do_read(CFG, 2)
    assert out["body"] == "Hello there" and out["body_format"] == "html"


def test_read_missing_uid(fake):
    with pytest.raises(s.BridgeError):
        s.do_read(CFG, 99)


def test_read_truncates(fake, monkeypatch):
    fake.messages[4] = _mail().replace(b"Hello there", b"x" * 5000)
    out = s.do_read(CFG, 4, max_chars=500)
    assert out["body_truncated"] and len(out["body"]) == 500


def test_unknown_folder(fake):
    with pytest.raises(s.BridgeError):
        s.do_search(CFG, "Nope")


def test_list_folders_with_counts(fake):
    out = s.do_list_folders(CFG, include_counts=True)
    assert out["folders"][0] == {"name": "INBOX", "flags": ["\\HasNoChildren"], "selectable": True,
                                 "messages": 3, "unread": 1}


def test_save_draft(fake):
    out = s.do_save_draft(CFG, ["Boss <boss@corp.com>"], "Hello", "Body text", in_reply_to="<abc@example.ch>")
    assert out["saved"] and out["to"] == ["boss@corp.com"]
    mailbox, flags, raw = fake.appended[0]
    assert mailbox == '"Drafts"' and "\\Draft" in flags
    assert b"In-Reply-To: <abc@example.ch>" in raw


# ---------------------------------------------------------------- sending


def test_recipient_validation():
    assert s.parse_recipients(["A <a@b.com>", "c@d.com"], "to") == ["a@b.com", "c@d.com"]
    with pytest.raises(ValueError):
        s.parse_recipients(["not-an-address"], "to")
    with pytest.raises(ValueError):
        s.parse_recipients(["a@b.com\r\nBcc: x@y.com"], "to")


def test_subject_injection_blocked():
    with pytest.raises(ValueError):
        s.build_message(CFG, ["a@b.com"], "Hi\r\nBcc: x@y.com", "body")


def test_send_blocked_by_allowlist_before_connecting(monkeypatch):
    cfg = s.Config(user="user@example.com", enable_send=True, send_allowlist=("@corp.com",))

    def no_network(*a, **k):
        raise AssertionError("must not connect")

    monkeypatch.setattr(s.smtplib, "SMTP", no_network)
    with pytest.raises(ValueError, match="nothing was sent"):
        s.do_send(cfg, ["boss@corp.com"], "Hi", "Body", bcc=["leak@evil.com"])


def test_send_uses_bridge(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["where"] = (host, port)

        def starttls(self, context):
            sent["tls"] = True

        def login(self, user, pw):
            sent["login"] = (user, pw)

        def send_message(self, msg, from_addr, to_addrs):
            sent["to"] = to_addrs
            sent["bcc_header"] = msg["Bcc"]
            return {}

        def quit(self):
            pass

    monkeypatch.setattr(s.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(s, "check_pin", lambda sock, cfg: None)
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "bridge-pw")
    s.get_password.cache_clear()
    out = s.do_send(CFG, ["a@b.com"], "Hi", "Body", bcc=["c@d.com"])
    assert out["sent"]
    assert sent["where"] == ("127.0.0.1", 1025) and sent["tls"]
    assert sent["login"] == ("user@example.com", "bridge-pw")
    assert sent["to"] == ["a@b.com", "c@d.com"]
    assert sent["bcc_header"] is None  # Bcc never appears in the headers
    s.get_password.cache_clear()


# ---------------------------------------------------------------- MCP wiring


def _tool_names(cfg):
    import anyio
    from mcp import Client

    async def go():
        async with Client(s.build_server(cfg)) as c:
            return sorted(t.name for t in (await c.list_tools()).tools)

    return anyio.run(go)


def test_tools_default_read_only():
    assert _tool_names(CFG) == ["list_folders", "read_message", "search_messages"]


def test_tools_with_drafts_and_send():
    cfg = s.Config(user="user@example.com", enable_drafts=True, enable_send=True)
    assert _tool_names(cfg) == ["list_folders", "read_message", "save_draft", "search_messages", "send_message"]


def _patch_imap(monkeypatch, conn):
    """Make imaplib.IMAP4(...) return conn, keeping IMAP4.error/abort for except clauses."""
    import imaplib

    class Factory:
        error = imaplib.IMAP4.error
        abort = imaplib.IMAP4.abort

        def __new__(cls, *a, **k):
            return conn

    monkeypatch.setattr(s.imaplib, "IMAP4", Factory)


# ---------------------------------------------------------------- review hardening


@pytest.mark.parametrize("bad", ["a\x00b", "a\tb", "a\x1bb", "a\x7fb", "x\rA1 LOGOUT"])
def test_control_characters_refused_everywhere(bad):
    with pytest.raises(ValueError):
        s.quote(bad)
    with pytest.raises(ValueError):
        s.mailbox_arg(bad)
    with pytest.raises(ValueError):
        s.build_search(text=bad)


def test_overlong_values_refused():
    with pytest.raises(ValueError):
        s.build_search(subject="x" * (s.MAX_TERM_CHARS + 1))
    with pytest.raises(ValueError):
        s.mailbox_arg("f" * (s.MAX_FOLDER_CHARS + 1))
    with pytest.raises(ValueError):
        s.build_message(CFG, ["a@b.com"], "Hi", "x" * (s.MAX_BODY_CHARS + 1))


def test_recipients_strict():
    for bad in ["a@b", "@b.com", "a@", "a b@c.com", 'x"@y.com', "a@b.com\tc@d.com"]:
        with pytest.raises(ValueError):
            s.parse_recipients([bad], "to")


def test_draft_folder_is_fixed_by_config(fake):
    import inspect

    assert "drafts_folder" not in inspect.signature(s.do_save_draft).parameters
    cfg = s.Config(user="user@example.com", drafts_folder="Folders/Claude drafts")
    s.do_save_draft(cfg, ["a@b.com"], "Hi", "Body")
    assert fake.appended[0][0] == '"Folders/Claude drafts"'


def test_drafts_tool_has_no_folder_argument():
    import anyio
    from mcp import Client

    async def go():
        async with Client(s.build_server(s.Config(user="user@example.com", enable_drafts=True))) as c:
            tools = {t.name: t for t in (await c.list_tools()).tools}
            return tools["save_draft"].input_schema["properties"]

    assert "drafts_folder" not in anyio.run(go)


def test_read_rejects_bad_uid(fake):
    with pytest.raises(ValueError):
        s.do_read(CFG, 0)
    with pytest.raises(ValueError):
        s.do_read(CFG, -5)


def test_read_ignores_unsolicited_fetch(fake, monkeypatch):
    other = _mail().replace(b"Hello there", b"WRONG MESSAGE")
    real_uid = fake.uid

    def uid(command, *args):
        typ, data = real_uid(command, *args)
        if command == "FETCH":
            data = [(b"9 (UID 9 FLAGS () BODY[] {%d}" % len(other), other), b")", *data]
        return typ, data

    monkeypatch.setattr(fake, "uid", uid)
    assert s.do_read(CFG, 1)["body"] == "Hello there"


def test_imap_errors_mid_command_become_bridge_errors(monkeypatch):
    import imaplib

    class Boom:
        def starttls(self, ssl_context):
            pass

        def login(self, u, p):
            return "OK", [b""]

        def select(self, mailbox, readonly=False):
            raise imaplib.IMAP4.abort("socket error: EOF")

        def logout(self):
            pass

    _patch_imap(monkeypatch, Boom())
    monkeypatch.setattr(s, "check_pin", lambda sock, cfg: None)
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "secret-pw-123")
    s.get_password.cache_clear()
    with pytest.raises(s.BridgeError) as e:
        s.do_search(CFG)
    assert "secret-pw-123" not in str(e.value)
    s.get_password.cache_clear()


def test_failed_login_clears_cached_password(monkeypatch):
    import imaplib

    class Refuse:
        def starttls(self, ssl_context):
            pass

        def login(self, u, p):
            raise imaplib.IMAP4.error("AUTHENTICATIONFAILED")

        def logout(self):
            pass

    _patch_imap(monkeypatch, Refuse())
    monkeypatch.setattr(s, "check_pin", lambda sock, cfg: None)
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "old")
    s.get_password.cache_clear()
    with pytest.raises(s.BridgeError) as e:
        s.do_list_folders(CFG)
    assert "old" not in str(e.value)
    assert s.get_password.cache_info().currsize == 0


def test_starttls_failure_closes_socket(monkeypatch):
    closed = []

    class NoTLS:
        def starttls(self, ssl_context):
            raise OSError("handshake failed")

        def shutdown(self):
            closed.append(True)

    _patch_imap(monkeypatch, NoTLS())
    with pytest.raises(s.BridgeError):
        s.do_list_folders(CFG)
    assert closed == [True]


def test_smtp_failure_after_data_says_check_sent(monkeypatch):
    class FlakySMTP:
        def __init__(self, *a, **k):
            pass

        def starttls(self, context):
            pass

        def login(self, u, p):
            pass

        def send_message(self, *a, **k):
            raise s.smtplib.SMTPServerDisconnected("gone")

        def quit(self):
            pass

    monkeypatch.setattr(s.smtplib, "SMTP", FlakySMTP)
    monkeypatch.setattr(s, "check_pin", lambda sock, cfg: None)
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "pw")
    s.get_password.cache_clear()
    with pytest.raises(s.BridgeError, match="Sent folder"):
        s.do_send(CFG, ["a@b.com"], "Hi", "Body")
    s.get_password.cache_clear()


def test_tls_context_settings(tmp_path):
    import ssl

    ctx = s.tls_context(CFG)
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2 and ctx.verify_mode == ssl.CERT_NONE


def test_send_and_draft_stay_off_for_anything_but_explicit_yes(base_env):
    for v in ["", "0", "false", "no", "off", "maybe", "enable"]:
        cfg = s.Config.from_env({**base_env,
                                 "PROTON_MCP_ENABLE_SEND": v, "PROTON_MCP_ENABLE_DRAFTS": v})
        assert not cfg.enable_send and not cfg.enable_drafts


# ---------------------------------------------------------------- certificate pinning


def test_no_pin_means_no_login_attempt(monkeypatch):
    logins = []

    class NoPin:
        sock = object()

        def starttls(self, ssl_context):
            pass

        def login(self, u, p):
            logins.append(u)

        def shutdown(self):
            pass

    _patch_imap(monkeypatch, NoPin())
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "pw")
    with pytest.raises(s.ConfigError):
        s.do_list_folders(CFG)  # CFG has no pinned certificate
    assert logins == []


def test_smtp_wrong_certificate_sends_nothing(monkeypatch, base_env):
    calls = []

    class Impostor:
        sock = object()  # not Bridge's TLS socket

        def __init__(self, *a, **k):
            pass

        def starttls(self, context):
            pass

        def login(self, u, p):
            calls.append("login")

        def send_message(self, *a, **k):
            calls.append("send")

        def close(self):
            calls.append("close")

    monkeypatch.setattr(s.smtplib, "SMTP", Impostor)
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "pw")
    cfg = s.Config.from_env({**base_env, "PROTON_MCP_ENABLE_SEND": "1"})
    with pytest.raises(s.BridgeError, match="password was not sent"):
        s.do_send(cfg, ["a@b.com"], "Hi", "Body")
    assert calls == ["close"]


class _TinyIMAPServer:
    """A real STARTTLS IMAP server on 127.0.0.1, just enough for LIST."""

    def __init__(self, cert, key):
        import socket
        import threading

        self.cert, self.key = cert, key
        self.events: list[str] = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        import ssl

        sock, _ = self.listener.accept()
        try:
            f = sock.makefile("rb")
            sock.sendall(b"* OK IMAP4rev1 ready\r\n")
            while True:
                line = f.readline()
                if not line:
                    break
                tag, cmd = line.decode().split(" ", 2)[:2]
                cmd = cmd.strip().upper()
                if cmd == "CAPABILITY":
                    sock.sendall(b"* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN\r\n" + f"{tag} OK done\r\n".encode())
                elif cmd == "STARTTLS":
                    sock.sendall(f"{tag} OK begin TLS\r\n".encode())
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain(self.cert, self.key)
                    sock = ctx.wrap_socket(sock, server_side=True)
                    f = sock.makefile("rb")
                elif cmd == "LOGIN":
                    self.events.append("login")
                    sock.sendall(f"{tag} OK logged in\r\n".encode())
                elif cmd == "LIST":
                    sock.sendall(b'* LIST (\\HasNoChildren) "/" "INBOX"\r\n' + f"{tag} OK done\r\n".encode())
                elif cmd == "LOGOUT":
                    sock.sendall(b"* BYE\r\n" + f"{tag} OK done\r\n".encode())
                    break
                else:
                    sock.sendall(f"{tag} BAD\r\n".encode())
        except OSError:
            pass
        finally:
            sock.close()
            self.listener.close()


def _pinned_cfg(port, cert_path):
    return s.Config(user="user@example.com", imap_port=port, cert_pins=s.load_cert_pins(str(cert_path)), timeout=5)


def test_end_to_end_pinned_certificate_logs_in(certs, monkeypatch):
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "pw")
    s.get_password.cache_clear()
    srv = _TinyIMAPServer(*certs["bridge"])
    out = s.do_list_folders(_pinned_cfg(srv.port, certs["bridge"][0]))
    assert [f["name"] for f in out["folders"]] == ["INBOX"]
    assert srv.events == ["login"]
    s.get_password.cache_clear()


def test_end_to_end_impostor_never_gets_the_password(certs, monkeypatch):
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "pw")
    s.get_password.cache_clear()
    srv = _TinyIMAPServer(*certs["impostor"])  # something else on Bridge's port
    with pytest.raises(s.BridgeError, match="password was not sent"):
        s.do_list_folders(_pinned_cfg(srv.port, certs["bridge"][0]))
    srv.thread.join(5)
    assert srv.events == []
    s.get_password.cache_clear()
