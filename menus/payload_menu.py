"""Payload Generator Studio menu."""

from core import paths, ui
from menus.common import guarded
from payloads import studio


def menu() -> None:
    while True:
        choice = ui.choose("PAYLOAD GENERATOR STUDIO", [
            "SSH Payload Generator", "HTTP Custom Payload Generator",
            "Apache Payload Generator", "Nginx Payload Generator",
            "Jenkins Payload Generator", "WebSocket Payload Generator",
            "HTTP CONNECT Payload Generator", "SSL/TLS Payload Generator",
            "Custom Host Header Generator", "Custom HTTP Request Generator",
            "Template Library", "Save a Payload", "Edit a Payload", "Delete a Payload",
            "Test a Payload", "Export Payloads", "Import Payloads", "Payload History",
            "Compare Payloads", "Validate a Payload",
        ])
        if choice is None:
            return
        kinds = ["ssh", "http_custom", "apache", "nginx", "jenkins", "websocket",
                 "connect", "tls", "host_header", "custom"]
        if choice <= 10:
            generate(kinds[choice - 1])
        else:
            [library, save_payload, edit_payload, delete_payload, test_payload,
             export_payloads, import_payloads, history, compare, validate][choice - 11]()


@guarded("Payload generator")
def generate(kind: str) -> None:
    label = studio.KINDS[kind]
    ui.header(label, "Values come from the real server settings")
    host = ui.ask("Host / domain", studio._host())
    if not host:
        return
    if kind == "ssh":
        output = studio.generate("ssh", host=host,
                                 username=ui.ask("Username", "user") or "user")
    else:
        path = ui.ask("Request path", "/sshws" if kind in ("http_custom", "websocket")
                      else "/")
        port = ui.ask_int("Port", 443 if ui.confirm("Use TLS?", False) else 80, 1, 65535)
        method = ui.ask("HTTP method", "GET")
        tls = ui.confirm("TLS?", False)
        output = studio.generate(kind, host=host, path=path, port=port, method=method, tls=tls)
    ui.blank()
    ui.safe_print(output)
    ui.blank()
    problems = studio.validate(output)
    if problems:
        for problem in problems:
            ui.warn(problem)
    else:
        ui.ok("The template is syntactically valid.")
    ui.info("The [crlf] form is what HTTP Custom and HTTP Injector expect.")
    if ui.confirm("Save this payload?", False):
        name = ui.ask("Name")
        if name:
            ok, message = studio.save(name, kind, output)
            (ui.ok if ok else ui.error)(message)


@guarded("Template library")
def library() -> None:
    ui.section("Presets from this server")
    ui.table(["Target", "Request shape"], studio.preset_summary(), [16, 56])
    ui.section("Saved payloads")
    rows = studio.all_payloads()
    if not rows:
        ui.info("Nothing is saved yet.")
        return
    ui.table(["Name", "Kind", "Updated"],
             [[row["name"], row["kind"],
               __import__("time").strftime("%Y-%m-%d %H:%M",
                                           __import__("time").localtime(row["updated"]))]
              for row in rows])
    if ui.confirm("Show one payload?", False):
        name = ui.ask("Name")
        row = studio.get(name or "")
        if row:
            ui.blank()
            ui.safe_print(row["content"])


@guarded("Save payload")
def save_payload() -> None:
    name = ui.ask("Name")
    if not name:
        return
    kind = ui.ask("Kind (ssh, http_custom, nginx, apache, jenkins, websocket, "
                  "connect, tls, custom)", "custom")
    ui.info("Type the payload. One empty line finishes it.")
    lines = []
    while True:
        line = ui._read("| ")
        if line == "":
            break
        lines.append(line)
    if not lines:
        return
    ok, message = studio.save(name, kind if kind in studio.KINDS else "custom",
                              "\n".join(lines))
    (ui.ok if ok else ui.error)(message)


@guarded("Edit payload")
def edit_payload() -> None:
    name = ui.ask("Name")
    row = studio.get(name or "")
    if not row:
        ui.error("No such payload.")
        return
    ui.blank()
    ui.safe_print(row["content"])
    if not ui.confirm("Replace it with new text?", False):
        return
    ui.info("Type the new payload. One empty line finishes it.")
    lines = []
    while True:
        line = ui._read("| ")
        if line == "":
            break
        lines.append(line)
    if lines:
        ok, message = studio.save(row["name"], row["kind"], "\n".join(lines))
        (ui.ok if ok else ui.error)(message)


@guarded("Delete payload")
def delete_payload() -> None:
    name = ui.ask("Name")
    if not name:
        return
    ok, message = studio.delete(name)
    (ui.ok if ok else ui.error)(message)


@guarded("Test payload")
def test_payload() -> None:
    name = ui.ask("Saved name (empty = build one now)")
    if name:
        row = studio.get(name)
        if not row:
            ui.error("No such payload.")
            return
        kind, text = row["kind"], row["content"]
    else:
        kind = ui.ask("Kind", "http_custom")
        text = studio.generate(kind if kind in studio.KINDS else "custom",
                               host=studio._host())
    host = ui.ask("Target host (must be this server)", studio._host())
    port = ui.ask_int("Port", 443 if ui.confirm("TLS?", False) else 80, 1, 65535)
    result = studio.test(kind, text, host or "", port)
    (ui.ok if result["ok"] else ui.error)(result["detail"])


@guarded("Export payloads")
def export_payloads() -> None:
    path = ui.ask("File path", str(paths.ETC / "payloads.json"))
    if not path:
        return
    ok, message = studio.export(path)
    (ui.ok if ok else ui.error)(message)


@guarded("Import payloads")
def import_payloads() -> None:
    path = ui.ask("File path")
    if not path:
        return
    ok, message = studio.import_file(path)
    (ui.ok if ok else ui.error)(message)


@guarded("Payload history")
def history() -> None:
    rows = studio.history(20)
    if not rows:
        ui.info("No payload action yet.")
        return
    ui.table(["Time", "Action", "Name"],
             [[__import__("time").strftime("%m-%d %H:%M",
                                           __import__("time").localtime(row["ts"])),
               row["action"], row["detail"]] for row in rows])


@guarded("Compare payloads")
def compare() -> None:
    left = ui.ask("First name")
    right = ui.ask("Second name")
    a, b = studio.get(left or ""), studio.get(right or "")
    if not a or not b:
        ui.error("Both payloads must exist.")
        return
    for line in studio.compare(a["content"], b["content"]):
        ui.safe_print(line)


@guarded("Validate payload")
def validate() -> None:
    name = ui.ask("Saved name (empty = type one now)")
    if name:
        row = studio.get(name)
        if not row:
            ui.error("No such payload.")
            return
        text = row["content"]
    else:
        ui.info("Type the payload. One empty line finishes it.")
        lines = []
        while True:
            line = ui._read("| ")
            if line == "":
                break
            lines.append(line)
        text = "\n".join(lines)
    problems = studio.validate(text)
    if problems:
        for problem in problems:
            ui.warn(problem)
    else:
        ui.ok("No problem found in the template.")
