"""Kontrola vydání Kvízu: python3 testy/test_vydani.py

Appka se aktualizuje podle verze.json a kviz.apk z tohohle repa. Když se rozejdou
nebo má APK jiný podpis, aktualizace se rozbije všem, kdo už Kvíz mají.
Stačí samotný Python, nic se neinstaluje a nikam se nepřipojuje.
"""
import hashlib
import json
import re
import struct
import unittest
import zipfile
import zlib
from pathlib import Path

KOREN = Path(__file__).resolve().parent.parent
APK = KOREN / "kviz.apk"
BALIK = "cz.kviz"
# Otisk podpisového certifikátu. S jiným podpisem Android aktualizaci odmítne
# a Kvíz by se musel odinstalovat i s klíči a otázkami. Neměnit jen proto, aby test prošel.
OTISK = "b96db1d124635ce061d4e280630f07f9f23a8638aeb168c004117c56534400eb"

VERSION_CODE, MIN_SDK = 0x0101021B, 0x0101020C


def u16(d, i):
    return struct.unpack_from("<H", d, i)[0]


def u32(d, i):
    return struct.unpack_from("<I", d, i)[0]


def texty(d, zac):
    """Tabulka textů z binárního XML."""
    pocet, utf8 = u32(d, zac + 8), u32(d, zac + 16) & 0x100
    data = zac + u32(d, zac + 20)
    vysledek = []
    for n in range(pocet):
        i = data + u32(d, zac + 28 + 4 * n)
        if utf8:
            i += 2 if d[i] & 0x80 else 1  # délka ve znacích
            delka = d[i]
            i += 1
            if delka & 0x80:
                delka = (delka & 0x7F) << 8 | d[i]
                i += 1
            vysledek.append(d[i:i + delka].decode("utf-8", "replace"))
        else:
            delka = u16(d, i)
            i += 2
            if delka & 0x8000:
                delka = (delka & 0x7FFF) << 16 | u16(d, i)
                i += 2
            vysledek.append(d[i:i + 2 * delka].decode("utf-16-le", "replace"))
    return vysledek


def manifest(d):
    """Balík, kód verze a nejnižší Android z binárního AndroidManifest.xml."""
    slova, cisla, nalez = [], [], {}
    i = u16(d, 2)
    while i < len(d):
        typ, hlavicka, delka = u16(d, i), u16(d, i + 2), u32(d, i + 4)
        if typ == 0x0001:
            slova = texty(d, i)
        elif typ == 0x0180:
            cisla = [u32(d, j) for j in range(i + hlavicka, i + delka, 4)]
        elif typ == 0x0102:
            telo = i + hlavicka
            znacka = slova[u32(d, telo + 4)]
            a, krok = telo + u16(d, telo + 8), u16(d, telo + 10)
            for n in range(u16(d, telo + 12)):
                j = a + n * krok
                jmeno, hodnota = u32(d, j + 4), u32(d, j + 16)
                cislo = cisla[jmeno] if jmeno < len(cisla) else None
                if znacka == "manifest" and cislo == VERSION_CODE:
                    nalez["kod"] = hodnota
                elif znacka == "manifest" and slova[jmeno] == "package":
                    nalez["balik"] = slova[hodnota]
                elif znacka == "uses-sdk" and cislo == MIN_SDK:
                    nalez["min_sdk"] = hodnota
        i += delka
    return nalez


def cast(d, i=0):
    """Úsek, před kterým je jeho délka."""
    return d[i + 4:i + 4 + u32(d, i)]


def otisky(apk):
    """SHA-256 podpisových certifikátů z bloku APK Signature Scheme v2 a v3."""
    konec = apk.rindex(b"PK\x05\x06")
    adresar = u32(apk, konec + 16)
    if apk[adresar - 16:adresar] != b"APK Sig Block 42":
        return []
    velikost = struct.unpack_from("<Q", apk, adresar - 24)[0]
    i, vysledek = adresar - velikost, []
    while i < adresar - 24:
        delka, druh = struct.unpack_from("<QI", apk, i)
        if druh in (0x7109871A, 0xF05368C0):
            podepsano = cast(cast(cast(apk[i + 12:i + 8 + delka])))
            certifikaty = cast(podepsano, 4 + u32(podepsano, 0))
            vysledek.append(hashlib.sha256(cast(certifikaty)).hexdigest())
        i += 8 + delka
    return vysledek


class Vydani(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            with zipfile.ZipFile(APK) as z:
                obsah = {n: z.read(n) for n in z.namelist()}  # čtení ověří i kontrolní součty
        except (zipfile.BadZipFile, zlib.error, EOFError) as e:
            raise AssertionError(f"kviz.apk je poškozený nebo neúplný: {e}") from e
        cls.manifest = manifest(obsah["AndroidManifest.xml"])
        cls.kod_appky = b"".join(d for n, d in obsah.items() if n.endswith(".dex"))

    def test_verze_json_sedi_s_apk(self):
        kod = json.loads((KOREN / "verze.json").read_text("utf-8"))["kod"]
        self.assertIs(type(kod), int)
        self.assertEqual(kod, self.manifest["kod"],
                         "verze.json a kviz.apk nejsou ze stejného vydání: "
                         "appka by aktualizaci nenabídla, nebo nabízela pořád dokola")

    def test_balik_a_podpis_zustaly(self):
        self.assertEqual(self.manifest["balik"], BALIK)
        nalezene = otisky(APK.read_bytes())
        self.assertTrue(nalezene, "kviz.apk nemá podpis v2 ani v3")
        self.assertEqual(set(nalezene), {OTISK}, "jiný podpis: přes starou verzi nepůjde nainstalovat")

    def test_appka_hleda_aktualizaci_tady(self):
        for soubor in (b"verze.json", b"kviz.apk"):
            self.assertIn(b"https://vlasatabomba.github.io/kviz-app/" + soubor, self.kod_appky)

    def test_web_pise_spravny_android(self):
        web = (KOREN / "index.html").read_text("utf-8")
        android = int(re.search(r"Android (\d+) a novější", web)[1])
        sdk = {14: 34, 15: 35, 16: 36}  # další Android sem připiš
        self.assertEqual(sdk.get(android), self.manifest["min_sdk"])

    def test_odkazy_na_webu_vedou_na_existujici_soubory(self):
        for stranka in ("index.html", "soukromi.html"):
            for odkaz in re.findall(r'(?:href|src)="([^"]+)"', (KOREN / stranka).read_text("utf-8")):
                if not re.match(r"https?:|mailto:|#", odkaz):
                    cil = KOREN / re.split(r"[?#]", odkaz)[0]
                    self.assertTrue((cil / "index.html" if cil.is_dir() else cil).is_file(),
                                    f"{stranka}: odkaz na {odkaz} nikam nevede")


if __name__ == "__main__":
    unittest.main()
