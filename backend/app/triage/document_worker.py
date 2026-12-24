"""One document per child. Only extract text, never render or resolve references."""

import codecs
import errno
import io
import sys
import zipfile
from html.parser import HTMLParser

import pypdf.filters  # noqa: F401 - preload the PDF codecs before denying file access
from defusedxml import ElementTree  # type: ignore[import-untyped]
from pypdf import PdfReader


def read_docx(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        files = archive.infolist()
        if len(files) > 512 or sum(f.file_size for f in files) > 24_000_000:
            raise ValueError
        if any(f.filename.lower().endswith("vbaproject.bin") for f in files):
            raise ValueError
        document = archive.getinfo("word/document.xml")
        if document.file_size > 3_000_000:
            raise ValueError
        root = ElementTree.fromstring(archive.read(document), forbid_dtd=True)
        ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
        return "\n".join(
            "".join(node.text or "" for node in paragraph.iter(ns + "t"))
            for paragraph in root.iter(ns + "p")
        )


def read_pdf(data: bytes) -> str:
    if not data.startswith(b"%PDF-"):
        raise ValueError
    pdf = PdfReader(io.BytesIO(data))
    if pdf.is_encrypted or len(pdf.pages) > 80:
        raise ValueError
    pages = []
    size = 0
    for page in pdf.pages:
        text = page.extract_text()
        size += len(text)
        if size > 50000:
            raise ValueError
        pages.append(text)
    return "\n".join(pages)


class ArticleText(HTMLParser):
    """Collect text without running scripts, resolving URLs or loading images."""

    def __init__(self) -> None:
        super().__init__()
        self.skip = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "noscript", "nav", "footer", "head", "iframe", "svg"}:
            self.skip += 1
        if tag in {"h1", "h2", "li", "p", "br", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript", "nav", "footer", "head", "iframe", "svg"}:
            self.skip = max(0, self.skip - 1)

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.parts.append(data)


def restrict(event: str, args: tuple[object, ...]) -> None:
    if event.startswith(("socket.", "subprocess.", "os.system", "os.exec")):
        raise PermissionError


def confine() -> None:
    """Install a default-deny syscall filter before reading any user bytes."""
    import resource

    import pyseccomp as seccomp  # type: ignore[import-untyped]

    for name in (
        "utf-8-sig",
        "utf-16",
        "utf-16-be",
        "utf-16-le",
        "cp437",
        "cp1252",
        "mac_roman",
        "unicode_escape",
        "raw_unicode_escape",
        "latin1",
        "gb18030",
        "big5",
        "shift_jis",
        "charmap",
    ):
        codecs.lookup(name)
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (6, 6))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    policy = seccomp.SyscallFilter(defaction=seccomp.ERRNO(errno.EPERM))
    for name in (
        "exit",
        "exit_group",
        "close",
        "brk",
        "mmap",
        "munmap",
        "mremap",
        "madvise",
        "mprotect",
        "futex",
        "rt_sigaction",
        "rt_sigprocmask",
        "rt_sigreturn",
        "clock_gettime",
        "getrandom",
        "getpid",
        "gettid",
    ):
        policy.add_rule(seccomp.ALLOW, name)
    policy.add_rule(seccomp.ALLOW, "read", seccomp.Arg(0, seccomp.EQ, 0))
    policy.add_rule(seccomp.ALLOW, "write", seccomp.Arg(0, seccomp.EQ, 1))
    policy.load()


if __name__ == "__main__":
    suffix = sys.argv[1]
    if sys.platform == "linux":
        try:
            confine()
        except Exception:
            sys.exit(78)
    elif suffix not in {"txt", "json"}:
        sys.exit(78)
    sys.addaudithook(restrict)
    data = sys.stdin.buffer.read(4_000_001)
    if suffix == "article":
        parser = ArticleText()
        parser.feed(data.decode("utf-8", errors="replace"))
        parser.close()
        text = "\n".join(
            line.strip() for line in "".join(parser.parts).splitlines() if line.strip()
        )
    elif suffix == "pdf":
        text = read_pdf(data)
    elif suffix == "docx":
        text = read_docx(data)
    else:
        text = data.decode("utf-8-sig")
    if not text.strip() or len(text) > 50000 or "\x00" in text:
        sys.exit(2)
    sys.stdout.buffer.write(text.encode("utf-8"))
