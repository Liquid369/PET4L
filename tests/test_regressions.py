# No device, network or saved user data.
import os
import ssl
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
sys.path.insert(0, os.path.join(ROOT, 'src'))

from PyQt5.QtCore import QObject, Qt, pyqtSignal  # noqa: E402
from PyQt5.QtGui import QIcon  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

app = QApplication.instance() or QApplication([])

import database  # noqa: E402
import mainApp  # noqa: E402
import mainWindow  # noqa: E402
import tabRewards  # noqa: E402
import utils  # noqa: E402
from bitcoin import dbl_sha256, privkey_to_pubkey  # noqa: E402
from hwdevice import HWdevice  # noqa: E402
from ledgerClient import LedgerApi  # noqa: E402
from pivx_hashlib import generate_privkey, pubkey_to_address, wif_to_privkey  # noqa: E402
from rpcClient import RpcClient  # noqa: E402

# 1 input, 1 P2PKH output
RAW_TX = "01000000" "01" + "11" * 32 + "00000000" "00" "ffffffff" "01" "00e1f50500000000" \
         "1976a914" + "22" * 20 + "88ac" "00000000"


class Signals(QObject):
    sig_UTXOsLoading = pyqtSignal(int)


def utxo(txid, confirmations=5, coinstake=False, staker=""):
    return {"txid": txid * 32, "vout": 0, "satoshis": 10**8, "confirmations": confirmations, "script": "",
            "receiver": "D1", "coinstake": coinstake, "staker": staker}


class RewardsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with patch.object(database, "database_File", os.path.join(tmp.name, "application.db")):
            self.db = database.Database(MagicMock())
        self.db.openDB()
        self.signals = Signals()
        self.w = MagicMock(sig_UTXOsLoading=self.signals.sig_UTXOsLoading, imgDir=os.path.join(ROOT, "img"),
                           copy_icon=QIcon(), coldStaking_icon=QIcon(), isTestnetRPC=False, rpcConnected=True)
        self.w.rpcClient.getFeePerKb.return_value = 0.0001
        self.w.parent.db = self.db
        self.w.parent.cache = {"lastAddress": "", "hwAcc": 0, "spathFrom": 0, "spathTo": 1, "intExt": 0}
        self.tab = tabRewards.TabRewards(self.w)
        self.tab.curr_addr = "D1"

    def test_only_immature_coinstakes_are_locked(self):
        self.db.addReward(utxo("aa"))
        self.db.addReward(utxo("bb", coinstake=True, staker="Sxyz"))
        self.db.addReward(utxo("cc", confirmations=500, coinstake=True))
        self.tab.display_utxos()
        box = self.tab.ui.rewardsList.box
        locked = {box.item(r, 2).text()[:2]: not box.item(r, 2).flags() & Qt.ItemIsSelectable for r in range(3)}
        self.assertEqual(locked, {"aa": False, "bb": True, "cc": False})
        self.assertEqual(self.db.getReward("bb" * 32, 0)["staker"], "Sxyz")

    def test_loader_skips_only_the_unavailable_utxo(self):
        self.w.apiClient.getAddressUtxos.return_value = [utxo(x) for x in ("01", "02", "03", "04")]
        txes = {x * 32: RAW_TX if x != "02" else None for x in ("01", "02", "03", "04")}
        with patch.object(tabRewards, "TxCache", lambda _: txes):
            self.tab.load_utxos_thread(None)
        self.assertEqual({u["txid"][:2] for u in self.db.getRewardsList()}, {"01", "03", "04"})

    def test_send_with_nothing_selected(self):
        self.tab.dest_addr = pubkey_to_address(privkey_to_pubkey(wif_to_privkey(generate_privkey())))
        with patch.object(tabRewards, "checkTxInputs", return_value=None) as check:
            self.tab.SendRewards()
        check.assert_called_once_with(self.w, 0)


class DeviceTest(unittest.TestCase):
    def test_bip32_scan_passes_the_network(self):
        device = MagicMock()
        device.api.scanForAddress.side_effect = lambda acc, i, intExt=0, isTestnet=False: "%d %s %d" % (intExt, isTestnet, i)
        self.assertEqual(HWdevice.scanForBip32(device, 0, "0 True 3", isTestnet=True), (True, 3))

    def test_ledger_signature_is_always_65_bytes(self):
        def der(value):
            b = value.to_bytes(33, "big").lstrip(b"\0")
            b = b"\0" + b if b[0] & 0x80 else b
            return bytes([2, len(b)]) + b
        for r in (5 << 240, 5 << 248, 0x85 << 248):
            for s in (6 << 240, 6 << 248, 0x86 << 248):
                api, out = LedgerApi(MagicMock()), []
                api.sig1done.connect(out.append)
                api.mBox = MagicMock()
                body = der(r) + der(s)
                api.signature = bytearray([0x30, len(body)]) + body
                api.signMessageFinish()
                self.assertEqual(out, [(b"\x1f" + r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()])

    def test_non_ascii_message(self):
        wif = generate_privkey()
        addr = pubkey_to_address(privkey_to_pubkey(wif_to_privkey(wif)))
        for text in ("hello", "h\u00e9llo"):
            raw = text.encode()
            sig = utils.ecdsa_sign_bin(dbl_sha256(b"\x18DarkNet Signed Message:\n" + bytes([len(raw)]) + raw), wif)
            self.assertTrue(utils.ecdsa_verify_addr(text, sig, addr))


class AppTest(unittest.TestCase):
    def test_https_rpc_verifies_the_certificate(self):
        client = RpcClient("https", "127.0.0.1:1", "u", "p")
        self.assertEqual(client.httpConnection._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(client.httpConnection._context.check_hostname)

    def test_version_compare(self):
        for remote, newer in (("0.10.0", True), ("0.9.0", False), ("0.8.9", False), ("1.0.0", True)):
            w = MagicMock()
            w.parent.version = {"number": "0.9.0"}
            with patch.object(mainWindow, "getRemotePET4Lversion", return_value=remote):
                mainWindow.MainWindow.checkVersion(w, None)
            self.assertEqual("New Version" in w.versionMess, newer, remote)

    def test_uncaught_exception_is_logged(self):
        with self.assertLogs(level="ERROR") as log:
            try:
                raise ValueError("boom")
            except ValueError:
                mainApp.log_uncaught(*sys.exc_info())
        self.assertIn("boom", log.output[0])


if __name__ == '__main__':
    unittest.main()
