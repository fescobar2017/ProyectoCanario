"""Informe de incidente en PDF, sin bibliotecas externas."""

import os
import zlib
import base64
from collections import Counter
from datetime import datetime

import recursos

WIDTH, HEIGHT, MARGIN = 612, 792, 57        # carta, en puntos
TOP, BOTTOM = HEIGHT - 96, 54
INK, MUTED, LINE, SOFT = "17202B", "5B6775", "D8DEE5", "F4F5F6"
RED, YELLOW, GREEN, AMBER = "D5121E", "F6A623", "1B7F4F", "8A5800"
MAX_ROWS = 500                              # filas del anexo

# Ancho de los caracteres 32 a 255 (WinAnsi) en las fuentes estandar del PDF
WIDTHS = {
    "F1": (
        "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 "
        "556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 "
        "778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 "
        "556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584 "
        "350 556 350 222 556 333 1000 556 556 333 1000 667 333 1000 350 611 350 350 222 222 333 333 350 "
        "556 1000 333 1000 500 333 944 350 500 667 278 333 556 556 556 556 260 556 333 737 370 556 584 "
        "333 737 333 400 584 333 333 333 556 537 278 333 333 365 556 834 834 834 611 667 667 667 667 667 "
        "667 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 "
        "722 667 667 611 556 556 556 556 556 556 889 500 556 556 556 556 278 278 278 278 556 556 556 556 "
        "556 556 556 584 611 556 556 556 556 500 556 500"
    ),
    "F2": (
        "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 "
        "556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 "
        "667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 "
        "611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584 350 "
        "556 350 278 556 500 1000 556 556 333 1000 667 333 1000 350 611 350 350 278 278 500 500 350 556 "
        "1000 333 1000 556 333 944 350 500 667 278 333 556 556 556 556 280 556 333 737 370 556 584 333 "
        "737 333 400 584 333 333 333 611 556 278 333 333 365 556 834 834 834 611 722 722 722 722 722 722 "
        "1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 "
        "667 667 611 556 556 556 556 556 556 889 556 556 556 556 556 278 278 278 278 611 611 611 611 611 "
        "611 611 584 611 611 611 611 611 556 611 556"
    ),
}
WIDTHS = {k: [int(n) for n in v.split()] for k, v in WIDTHS.items()}

# Extensiones usadas por familias conocidas. Por si solas no permiten confirmar ninguna.
FAMILIES = {
    "ecc": "TeslaCrypt (primeras versiones)", "ezz": "TeslaCrypt", "exx": "TeslaCrypt",
    "locky": "Locky", "zepto": "Locky", "odin": "Locky", "wncry": "WannaCry", "wcry": "WannaCry",
    "cerber": "Cerber", "ryk": "Ryuk", "lockbit": "LockBit", "akira": "Akira", "conti": "Conti",
    "djvu": "STOP/Djvu", "phobos": "Phobos", "dharma": "Dharma", "hive": "Hive",
}


def encode(text: str) -> bytes:
    return str(text).encode("cp1252", "replace")


def text_width(text: str, font: str, size: float) -> float:
    table = WIDTHS[font]
    return sum(table[b - 32] for b in encode(text) if b >= 32) * size / 1000


def wrap(text: str, font: str, size: float, width: float) -> list:
    """Divide en lineas. Las palabras muy largas (rutas, hash) se cortan donde haga falta."""
    lines = []
    for paragraph in str(text).split("\n"):
        line = ""
        for word in paragraph.split(" "):
            trial = f"{line} {word}" if line else word
            if text_width(trial, font, size) <= width:
                line = trial
                continue
            if line:
                lines.append(line)
            while text_width(word, font, size) > width:
                cut = len(word)
                while cut > 1 and text_width(word[:cut], font, size) > width:
                    cut -= 1
                natural = max(word.rfind(c, 0, cut) for c in "\\/_-&?") + 1
                cut = natural if natural > cut // 2 else cut
                lines.append(word[:cut])
                word = word[cut:]
            line = word
        lines.append(line)
    return lines


class Report:
    def __init__(self, project: str, author: str):
        self.project, self.author, self.pages = project, author, []
        self.new_page()

    # --- Dibujo
    def put(self, command: str):
        self.pages[-1].append(command.encode("latin-1"))

    @staticmethod
    def rgb(color: str) -> str:
        return " ".join(f"{int(color[i:i + 2], 16) / 255:.3f}" for i in (0, 2, 4))

    def rect(self, x, y, width, height, color):
        self.put(f"{self.rgb(color)} rg {x:.1f} {y:.1f} {width:.1f} {height:.1f} re f")

    def text(self, x, y, text, size=10.5, font="F1", color=INK, right=False):
        if right:
            x -= text_width(text, font, size)
        raw = encode(text).replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        self.pages[-1].append(f"BT {self.rgb(color)} rg /{font} {size} Tf {x:.1f} {y:.1f} Td (".encode() + raw + b") Tj ET")

    def new_page(self):
        self.pages.append([])
        logo_w, logo_h = recursos.LOGO_JPG[0], recursos.LOGO_JPG[1]
        self.put(f"q {31 * logo_w / logo_h:.1f} 0 0 31 {MARGIN} {HEIGHT - 64} cm /Logo Do Q")
        self.text(WIDTH - MARGIN, HEIGHT - 45, self.project, 12, "F2", right=True)
        self.text(WIDTH - MARGIN, HEIGHT - 60, self.author, 10.5, color=MUTED, right=True)
        self.rect(0, HEIGHT - 78, WIDTH / 2, 3.4, RED)
        self.rect(WIDTH / 2, HEIGHT - 78, WIDTH / 2, 3.4, YELLOW)
        self.y = TOP

    def need(self, height: float):
        if self.y - height < BOTTOM:
            self.new_page()

    # --- Bloques
    def heading(self, text: str, keep: float = 60):
        """keep: espacio minimo para que el titulo no quede solo al final de la pagina."""
        self.need(34 + keep)
        self.y -= 28
        self.text(MARGIN, self.y, text, 14, "F2")
        self.y -= 9

    def paragraph(self, text: str, font="F1", color=INK, size=10.5):
        for line in wrap(text, font, size, WIDTH - 2 * MARGIN):
            self.need(14)
            self.y -= 14
            self.text(MARGIN, self.y, line, size, font, color)
        self.y -= 4

    def figures(self, items):
        width = (WIDTH - 2 * MARGIN) / len(items)
        labels = [wrap(label, "F1", 10, width - 24) for _, label, _ in items]
        height = 42 + 13 * max(map(len, labels))
        self.need(height + 8)
        self.y -= height + 8
        for i, (value, _, color) in enumerate(items):
            x = MARGIN + i * width
            self.rect(x, self.y, width - 4, height, SOFT)
            self.text(x + 10, self.y + height - 27, value, 20, "F2", color)
            for n, line in enumerate(labels[i]):
                self.text(x + 10, self.y + height - 42 - 13 * n, line, 10, color=MUTED)

    def table(self, rows, columns, header=True):
        """Cada celda es un texto o una tupla (texto, fuente, color)."""
        total = WIDTH - 2 * MARGIN
        size, step = 10, 12.5

        def draw(row, is_header):
            cells = []
            for value, share in zip(row, columns):
                text, font, color = value if isinstance(value, tuple) else (value, "F2" if is_header else "F1", INK)
                cells.append((wrap(text, font, size, total * share - 12), font, color))
            height = step * max(len(c[0]) for c in cells) + 8
            if self.y - height < BOTTOM:
                self.new_page()
                if header and not is_header:
                    draw(rows[0], True)
            if is_header:
                self.rect(MARGIN, self.y - height, total, height, SOFT)
            x = MARGIN
            for (lines, font, color), share in zip(cells, columns):
                for n, line in enumerate(lines):
                    self.text(x + 6, self.y - 13 - step * n, line, size, font, color)
                x += total * share
            self.y -= height
            self.rect(MARGIN, self.y, total, 0.6, LINE)

        for i, row in enumerate(rows):
            draw(row, header and i == 0)
        self.y -= 4

    # --- Archivo
    def save(self, path: str, title: str):
        objects = []

        def add(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        def stream(head: str, data: bytes) -> bytes:
            return f"<< {head} /Length {len(data)} >>\nstream\n".encode() + data + b"\nendstream"

        def string(text: str) -> bytes:
            return b"<" + ("\ufeff" + text).encode("utf-16-be").hex().encode() + b">"

        add(b"<< /Type /Catalog /Pages 2 0 R /Lang (es-CL) >>")
        add(b"")                            # paginas: se completa al final
        for name in ("Helvetica", "Helvetica-Bold"):
            add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>".encode())
        width, height, logo = recursos.LOGO_JPG
        add(stream(f"/Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB "
                   "/BitsPerComponent 8 /Filter /DCTDecode", base64.b64decode(logo)))
        info = add(b"<< /Title " + string(title) + b" /Author " + string(self.author)
                   + b" /Creator (CanaryDefender) >>")
        kids = []
        count = len(self.pages)
        for n, page in enumerate(list(self.pages), 1):
            self.pages.append(page)         # text() escribe en la ultima pagina de la lista
            self.text(MARGIN, 32, "CanaryDefender. Contiene información sensible del equipo.", 9, color=MUTED)
            self.text(WIDTH - MARGIN, 32, f"Página {n} de {count}", 9, color=MUTED, right=True)
            self.pages.pop()
            content = add(stream("/Filter /FlateDecode", zlib.compress(b"\n".join(page))))
            kids.append(add(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {WIDTH} {HEIGHT}] /Contents {content} 0 R "
                            "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> /XObject << /Logo 5 0 R >> >> >>".encode()))
        objects[1] = f"<< /Type /Pages /Count {count} /Kids [{' '.join(f'{k} 0 R' for k in kids)}] >>".encode()
        out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for n, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += f"{n} 0 obj\n".encode() + body + b"\nendobj\n"
        start = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
        out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info {info} 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()
        with open(path, "wb") as f:
            f.write(out)


# ----------------------------------------------------------------------------
# Contenido
# ----------------------------------------------------------------------------
def day(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%d-%m-%Y")


def clock(ts: float, ms: bool = False) -> str:
    text = datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")
    return text[:12] if ms else text[:8]


def plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def build(inc: dict, path: str, project: str, author: str):
    ev = inc.get("evidencia") or {}
    files, total = ev.get("archivos", []), ev.get("total_archivos", 0)
    sources = ev.get("fuentes", [])
    usable = [s for s in sources if s[1] in ("completo", "incompleto")]
    partial = any(s[1] != "completo" and not s[1].startswith("no compatible") for s in sources)
    restored = sum(r["ok"] for r in inc["restauraciones"])
    program = inc["programa"]
    name = os.path.basename(program.replace("\\", "/")) or "desconocido"
    latency = round((inc["suspension"] - inc["evento"]) * 1000) if inc.get("evento") else None
    children = len(inc["arbol"]) - 1
    n_keys = inc.get("n_claves", 0)
    ext = Counter(f[0].rpartition(".")[2].lower() for f in files).most_common(1)
    ext = ext[0][0] if ext else ""
    decoys = sum(os.path.basename(f[0].replace("\\", "/")).lower().startswith(("!00_", "zzz_respaldo")) for f in files)

    r = Report(project, author)
    r.y -= 22
    r.text(MARGIN, r.y, "Informe de incidente: posible ransomware detenido", 19, "F2")
    r.y -= 16
    r.text(MARGIN, r.y, f"{inc['id']} · Equipo {inc['equipo']} · Generado el "
           f"{datetime.now().strftime('%d-%m-%Y a las %H:%M')}", 10, color=MUTED)

    # 1
    r.heading("1. Resumen")
    text = (f"El {day(inc['suspension'])} a las {clock(inc['suspension'])}, CanaryDefender suspendió {name} en el equipo "
            f"{inc['equipo']}, después de que modificara un archivo señuelo. ")
    if not usable:
        text += "No fue posible determinar cuántos archivos alcanzó a cifrar. "
    elif total:
        text += (f"Antes de quedar suspendido se {'cifró' if total == 1 else 'cifraron'} "
                 f"{'al menos ' if partial else ''}{plural(total, 'archivo', 'archivos')}. ")
    else:
        text += "No se encontraron archivos con una extensión de cifrado agregada en ese período. "
    if restored:
        text += f"Se {'restauró' if restored == 1 else 'restauraron'} {plural(restored, 'archivo', 'archivos')}."
    elif n_keys:
        text += f"Se {'encontró 1 posible clave' if n_keys == 1 else f'encontraron {n_keys} posibles claves'} en su memoria."
    else:
        text += "No se encontraron claves en su memoria." if inc.get("analisis") else "El análisis de su memoria no se completó."
    r.paragraph(text)
    r.figures([
        (f"{latency} ms" if latency is not None else "Sin dato", "desde que tocó el señuelo hasta quedar suspendido", RED),
        (str(total) if usable else "Sin dato",
         "archivos cifrados detectados" + (" (registro parcial)" if usable and partial else ""), INK),
        (str(restored), "archivos restaurados", GREEN if restored else INK)])

    # 2
    r.heading("2. Línea de tiempo")
    measured, estimated = ("Registrado", "F1", GREEN), ("Estimado", "F1", AMBER)
    events = [(inc["inicio"], f"Se inicia {name} (PID {inc['pid']})", measured, True)]
    if ev.get("llegada"):
        events.append((ev["llegada"], "El archivo del programa llega a su carpeta", estimated, False))
    if files:
        events.append((files[0][1], "Primer archivo cifrado", estimated, True))
    if inc.get("evento"):
        events.append((inc["evento"], f"Modifica el señuelo {inc['canario']}", measured, True))
    events.append((inc["suspension"], "CanaryDefender suspende el programa" + (
        f" y {plural(children, 'proceso hijo', 'procesos hijos')}" if children else ""), measured, True))
    if inc.get("analisis"):
        events.append((inc["analisis"], f"Termina el análisis de memoria: {plural(n_keys, 'posible clave', 'posibles claves')}",
                       measured, False))
    if inc.get("clave_hora"):
        events.append((inc["clave_hora"], f"Se verifica la clave correcta (candidata {inc['clave_n']})", measured, False))
    for item in inc["restauraciones"]:
        events.append((item["hora"], f"Se restauran {item['ok']} de {item['total']} archivos en {item['carpeta']}",
                       measured, False))
    if inc.get("terminado"):
        events.append((inc["terminado"], f"Programa terminado por {inc.get('terminado_por', 'el operador')}", measured, False))
    same_day = len({day(e[0]) for e in events}) == 1
    rows = [["Hora" if same_day else "Fecha y hora", "Suceso", "Origen"]]
    for ts, what, origin, ms in sorted(events, key=lambda e: e[0]):
        hour = clock(ts, ms) if same_day else f"{day(ts)} {clock(ts, ms)}"
        rows.append([hour, (what, "F2", INK) if ts == inc["suspension"] else what, origin])
    shares = (.18, .65, .17) if same_day else (.29, .55, .16)
    r.table(rows, shares)
    r.paragraph("Registrado: lo midió la aplicación o Windows. Estimado: se dedujo de los cambios o las fechas de los archivos.", color=MUTED, size=10)

    # 3
    r.heading("3. Programa responsable")
    origin = ev.get("descarga") or {}
    if origin.get("url", "about:").startswith("about:"):       # el navegador oculto la direccion
        origin = {**origin, "url": ""}
    if origin.get("url"):
        source = "Descargado de internet: " + origin["url"]
        if origin.get("pagina"):
            source += "\nDesde la página: " + origin["pagina"]
    elif origin.get("zona") in ("3", "4"):
        source = "Descargado de internet. Windows no guardó la dirección."
    else:
        source = ("No determinado: el archivo no tiene la marca de descarga de Windows." if ev
                  else "No determinado: no se alcanzó a reunir la evidencia.")

    def bold(text):
        return (text, "F2", INK)
    r.table([
        [bold("Ruta"), program],
        [bold("Origen"), source],
        [bold("Llegó al equipo"), f"{day(ev['llegada'])} {clock(ev['llegada'])} (estimado)" if ev.get("llegada") else "Sin dato"],
        [bold("Usuario"), inc.get("usuario") or "Sin dato"],
        [bold("Iniciado por"), inc.get("padre") or "Sin dato"],
        [bold("Procesos"), f"PID {inc['pid']}" + (f" y {plural(children, 'proceso hijo', 'procesos hijos')}: "
                                                  + ", ".join(str(p[0]) for p in inc["arbol"][1:]) if children else "")],
        [bold("Firma digital"), ev.get("firma") or "Sin dato"],
        [bold("Tamaño"), f"{ev['tamano']:,} bytes".replace(",", ".") if ev.get("tamano") else "Sin dato"],
        [bold("SHA-256"), ev.get("sha256") or "Sin dato"]], (.22, .78), header=False)

    # 4
    r.heading("4. Identificación del ransomware", 90)
    family = FAMILIES.get(ext)
    r.paragraph(f"Resultado: extensión compatible con {family}. Confianza baja." if family
                else "Resultado: familia no identificada.", "F2")
    notes = ev.get("notas", [])
    r.table([
        ["Indicio", "Hallazgo", "Qué indica"],
        ["Extensión", f".{ext}" if ext else "No detectada",
         f"También la usa {family}. Por sí sola no permite confirmarlo: cualquier programa puede usarla." if family
         else "No figura en la lista de extensiones conocidas de la aplicación." if ext else "No hay datos para comparar."],
        ["Nota de rescate", "\n".join(n[0] for n in notes[:3]) or "No se encontró",
         "Posible nota, según su nombre. Hay que revisar su contenido." if notes else "No hay texto para comparar."],
        ["Hash", "No consultado", "La aplicación trabaja sin conexión. Se puede buscar el SHA-256 en un servicio de análisis."]],
        (.19, .33, .48))

    # 5
    r.heading("5. Archivos afectados")
    if files:
        folders = {}
        for full, _ in files:
            folder, _, base = full.replace("/", "\\").rpartition("\\")
            kind = base.rpartition(".")[0].rpartition(".")[2].lower()
            folders.setdefault(folder, Counter())[kind] += 1
        rows = [["Carpeta", "Tipos originales", "Cifrados"]]
        ranked = sorted(folders.items(), key=lambda x: -sum(x[1].values()))
        for folder, kinds in ranked[:15]:
            rows.append([folder, ", ".join(f"{n} .{k}" for k, n in kinds.most_common(4)), str(sum(kinds.values()))])
        if len(ranked) > 15:
            rows.append([f"Otras {len(ranked) - 15} carpetas", "", str(sum(sum(k.values()) for _, k in ranked[15:]))])
        rows.append([bold("Total"), "", bold(str(total))])
        r.table(rows, (.55, .3, .15))
        span = files[-1][1] - files[0][1] if total <= len(files) else 0
        text = f"Incluye {plural(decoys, 'señuelo', 'señuelos')} de CanaryDefender. " if decoys else ""
        if span > 0:
            text += f"Entre el primero y el último pasaron {span:.1f} segundos. ".replace(".", ",", 1)
        r.paragraph(text + "El listado está en el anexo.")
    else:
        r.paragraph("No se detectaron archivos con una extensión de cifrado agregada." if usable
                    else "No hay información disponible.")
    r.paragraph("Fuente: USN Journal de Windows; " + "; ".join(f"unidad {d} {s}" for d, s in sources) + "." if sources
                else "Fuente: USN Journal, sin datos.", color=MUTED, size=10)

    # 6
    r.heading("6. Cómo se detuvo")
    if inc.get("terminado"):
        end = f"Terminado por {inc.get('terminado_por', 'el operador')} el {day(inc['terminado'])} a las {clock(inc['terminado'])}"
    else:
        end = "Pendiente: al generar este informe no se había registrado el término del programa"
    r.table([
        ["Etapa", "Resultado"],
        ["Detección", f"Modificó el señuelo {inc['canario']}"],
        ["Contención", "Programa suspendido" + (f" junto con {plural(children, 'proceso hijo', 'procesos hijos')}" if children else "")
         + (f", a {latency} ms del evento" if latency is not None else "")],
        ["Análisis", f"Memoria revisada: {plural(n_keys, 'posible clave', 'posibles claves')}" if inc.get("analisis")
         else "Sin resultado registrado"],
        ["Recuperación", f"{plural(restored, 'archivo restaurado', 'archivos restaurados')}. Los archivos cifrados se conservaron"
         if restored else "No se han restaurado archivos con la aplicación"],
        ["Cierre", end]], (.2, .8))

    # 7
    r.heading("7. Evidencia conservada")
    rows = [["Archivo", "Contenido"], ["edr_audit.log", "Registro de actividad"],
            [f"incidentes\\{inc['id']}.json", "Datos completos de este incidente"]]
    if inc.get("volcado"):
        rows.append([os.path.basename(inc["volcado"].replace("\\", "/")), "Copia de la memoria del programa. Confidencial"])
    if inc.get("claves"):
        rows.append([os.path.basename(inc["claves"].replace("\\", "/")), "Posibles claves encontradas. Confidencial"])
    r.table(rows, (.5, .5))
    r.paragraph("Ubicación: C:\\CanaryDefender. Este informe no incluye las claves.", color=MUTED, size=10)

    # 8
    r.heading("8. Recomendaciones")
    advice = [] if inc.get("terminado") else ["Terminar el programa suspendido. No reanudarlo."]
    advice += ["Conservar la evidencia y una copia del programa antes de limpiar el equipo.",
               "Averiguar cómo llegó el programa al equipo y si otros usuarios lo recibieron.",
               "Buscar el mismo SHA-256 en los demás equipos."]
    if restored:
        advice.append("Comprobar que los archivos restaurados abran correctamente.")
    elif total:
        advice.append("Restaurar los archivos afectados desde un respaldo, o probar las claves encontradas.")
    advice.append("Volver a un snapshot o instalación limpia antes de usar el equipo.")
    for n, item in enumerate(advice, 1):
        r.paragraph(f"{n}. {item}")

    # 9
    r.heading("9. Límites de este informe")
    r.paragraph("Los archivos afectados se atribuyen al programa por la hora y la extensión, porque el USN Journal no indica qué "
                "proceso hizo cada cambio. No se incluyen archivos cifrados sin cambiar de nombre, carpetas de red ni unidades que "
                "no sean NTFS. El informe cubre solo este equipo y no demuestra que otros estén libres de la amenaza.")

    if files:
        r.new_page()
        r.heading("Anexo: archivos cifrados detectados")
        r.table([["Hora", "Archivo"]] + [[clock(ts, True), full] for full, ts in files[:MAX_ROWS]], (.18, .82))
        if total > MAX_ROWS:
            r.paragraph(f"Se muestran los primeros {MAX_ROWS} de {total}. Los datos guardados del incidente incluyen hasta 5.000.")
    r.save(path, f"Informe de incidente {inc['id']}")
