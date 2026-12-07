import importlib.util
import sys
import unittest
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from live_monitor import DetectionWindowEngine, LiveTrafficMonitor, list_capture_interfaces, packet_observation
from incidents import IncidentStore
from threat_intel import ThreatIntelStore

# Scapy is an optional dependency. The packet-adapter tests exercise real Scapy
# packet objects, so they must skip cleanly when Scapy is not installed instead
# of failing the core suite.
_SCAPY_AVAILABLE = importlib.util.find_spec("scapy") is not None


class LiveDetectionWindowTests(unittest.TestCase):
    @unittest.skipUnless(_SCAPY_AVAILABLE, "Scapy is not installed")
    def test_capture_interfaces_skip_down_devices_and_prioritize_up_devices(self):
        interfaces = {
            "dummy0": SimpleNamespace(name="dummy0", description="dummy0"),
            "eth0": SimpleNamespace(name="eth0", description="eth0"),
            "lo": SimpleNamespace(name="lo", description="lo"),
        }
        states = {"dummy0": "down", "eth0": "up", "lo": "unknown"}
        with patch("scapy.all.conf", SimpleNamespace(ifaces=interfaces)), patch(
            "live_monitor._interface_operstate", side_effect=lambda name: states[name]
        ):
            result = list_capture_interfaces()

        self.assertEqual([item["name"] for item in result], ["eth0", "lo"])

    def test_status_marks_sniffer_exception_as_stopped(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor = LiveTrafficMonitor(IncidentStore(Path(directory) / "traffic.sqlite3"))

            class FailedSniffer:
                running = True
                exception = RuntimeError("winpcap is not installed")

            monitor._sniffer = FailedSniffer()
            monitor._interface = "test0"

            status = monitor.status()

            self.assertFalse(status["running"])
            self.assertEqual(status["last_error"], "winpcap is not installed")

    def test_status_marks_permission_denied_capture_as_stopped(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor = LiveTrafficMonitor(IncidentStore(Path(directory) / "traffic.sqlite3"))

            class FailedSniffer:
                running = True
                exception = None

            monitor._sniffer = FailedSniffer()
            monitor._interface = "eth0"
            monitor._last_error = "[Errno 1] Operation not permitted"

            self.assertFalse(monitor.status()["running"])

    def test_start_retries_after_permission_denied_capture(self):
        class FakeSniffer:
            def __init__(self, **kwargs):
                self.running = False
                self.exception = None
            def start(self):
                self.running = True
            def stop(self):
                self.running = False

        with tempfile.TemporaryDirectory() as directory:
            monitor = LiveTrafficMonitor(IncidentStore(Path(directory) / "traffic.sqlite3"))
            failed_sniffer = FakeSniffer()
            failed_sniffer.running = True
            monitor._sniffer = failed_sniffer
            monitor._interface = "eth0"
            monitor._last_error = "[Errno 1] Operation not permitted"
            with patch("scapy.all.AsyncSniffer", FakeSniffer), patch(
                "live_monitor.list_capture_interfaces",
                return_value=[{"name": "eth0", "description": "Ethernet"}],
            ):
                status = monitor.start("eth0")
            self.assertTrue(status["running"])
            self.assertIsNot(monitor._sniffer, failed_sniffer)

    def test_status_reports_recent_packet_rates_without_packet_details(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor = LiveTrafficMonitor(IncidentStore(Path(directory) / "traffic.sqlite3"))
            observation = {
                "source_ip": "192.168.1.10", "destination_ip": "192.168.1.20",
                "protocol": "TCP", "destination_port": 443, "tcp_syn": True,
                "packet_bytes": 64,
            }
            with patch("live_monitor.packet_observation", return_value=observation):
                with patch("live_monitor.time.monotonic", return_value=1000.25):
                    with patch("live_monitor.time.time", return_value=1700000000.25):
                        monitor._on_packet(object())
                        status = monitor.status()

            self.assertEqual(len(status["traffic_history"]), 60)
            self.assertEqual(status["traffic_history"][-1], {
                "timestamp": 1700000000, "packets": 1, "bytes": 64,
            })
            self.assertEqual(status["protocols"], {"TCP": 1})
            self.assertNotIn("source_ip", status["traffic_history"][-1])

    def test_port_scan_requires_distinct_tcp_syn_ports_and_cooldown(self):
        engine = DetectionWindowEngine(port_scan_threshold=3)
        events = []
        for timestamp, port in enumerate((22, 80, 443)):
            events.extend(engine.process({
                "source_ip": "192.168.1.10", "destination_ip": "192.168.1.20",
                "protocol": "TCP", "destination_port": port, "tcp_syn": True,
                "packet_bytes": 60,
            }, now=timestamp))
        self.assertEqual([item["type"] for item in events], ["port_scan"])
        self.assertEqual(events[0]["evidence"]["distinct_ports"], 3)

    def test_repeated_same_port_does_not_become_port_scan(self):
        engine = DetectionWindowEngine(port_scan_threshold=3)
        results = [engine.process({
            "source_ip": "192.168.1.10", "destination_ip": "192.168.1.20",
            "protocol": "TCP", "destination_port": 443, "tcp_syn": True,
            "packet_bytes": 60,
        }, now=t) for t in range(5)]
        self.assertFalse(any(item["type"] == "port_scan" for batch in results for item in batch))

    def test_dos_rate_window_and_threshold(self):
        engine = DetectionWindowEngine(dos_threshold=4)
        results = []
        for t in range(4):
            results.extend(engine.process({
                "source_ip": "8.8.8.8", "destination_ip": "1.1.1.1",
                "protocol": "UDP", "destination_port": 53, "packet_bytes": 100,
            }, now=t))
        dos = [item for item in results if item["type"] == "dos"]
        self.assertEqual(len(dos), 1)
        self.assertEqual(dos[0]["evidence"]["packet_count"], 4)

    def test_internal_fanout_requires_private_destinations(self):
        engine = DetectionWindowEngine(lateral_threshold=3, dos_threshold=999)
        results = []
        for t, destination in enumerate(("10.0.0.2", "10.0.0.3", "10.0.0.4")):
            results.extend(engine.process({
                "source_ip": "10.0.0.20", "destination_ip": destination,
                "protocol": "TCP", "destination_port": 445, "tcp_syn": True,
                "packet_bytes": 70,
            }, now=t))
        self.assertEqual([item["type"] for item in results], ["lateral_movement"])

    def test_window_expiry_prevents_stale_scan(self):
        engine = DetectionWindowEngine(port_scan_threshold=3, scan_window=5, dos_threshold=999)
        for t, port in enumerate((22, 80)):
            engine.process({"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2",
                            "protocol": "TCP", "destination_port": port, "tcp_syn": True,
                            "packet_bytes": 60}, now=t)
        result = engine.process({"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2",
                                 "protocol": "TCP", "destination_port": 443, "tcp_syn": True,
                                 "packet_bytes": 60}, now=10)
        self.assertFalse(any(item["type"] == "port_scan" for item in result))



@unittest.skipUnless(_SCAPY_AVAILABLE, "Scapy is not installed; skipping live packet adapter tests")
class LivePacketAdapterTests(unittest.TestCase):
    def test_tcp_syn_packet_is_normalized_without_payload(self):
        from scapy.layers.inet import IP, TCP
        from scapy.packet import Raw
        packet = IP(src="192.168.1.10", dst="192.168.1.20") / TCP(dport=443, flags="S") / Raw(load=b"secret-payload")
        result = packet_observation(packet)
        self.assertEqual(result["protocol"], "TCP")
        self.assertEqual(result["destination_port"], 443)
        self.assertTrue(result["tcp_syn"])
        self.assertNotIn("payload", result)
        self.assertNotIn("secret-payload", str(result))

    def test_tcp_syn_ack_is_not_classified_as_scan_syn(self):
        from scapy.layers.inet import IP, TCP
        packet = IP(src="192.168.1.10", dst="192.168.1.20") / TCP(dport=443, flags="SA")
        self.assertFalse(packet_observation(packet)["tcp_syn"])

    def test_udp_and_icmp_are_normalized(self):
        from scapy.layers.inet import IP, UDP, ICMP
        udp = packet_observation(IP(src="8.8.8.8", dst="1.1.1.1") / UDP(dport=53))
        icmp = packet_observation(IP(src="10.0.0.1", dst="10.0.0.2") / ICMP())
        self.assertEqual((udp["protocol"], udp["destination_port"]), ("UDP", 53))
        self.assertEqual((icmp["protocol"], icmp["destination_port"]), ("ICMP", None))

    def test_non_ipv4_packet_is_ignored(self):
        from scapy.layers.l2 import Ether
        self.assertIsNone(packet_observation(Ether()))

    def test_capture_lifecycle_and_detection_persist_to_sqlite(self):
        from scapy.layers.inet import IP, TCP

        class FakeSniffer:
            instance = None
            def __init__(self, **kwargs):
                self.callback = kwargs["prn"]
                self.running = False
                self.exception = None
                FakeSniffer.instance = self
            def start(self):
                self.running = True
            def stop(self):
                self.running = False

        with tempfile.TemporaryDirectory() as directory:
            store = IncidentStore(Path(directory) / "live.sqlite3")
            monitor = LiveTrafficMonitor(store)
            with patch("scapy.all.AsyncSniffer", FakeSniffer), patch(
                "live_monitor.list_capture_interfaces",
                return_value=[
                    {"name": "test0", "description": "Test"},
                    {"name": "test1", "description": "Test"},
                ],
            ):
                started = monitor.start("test0")
                self.assertTrue(started["running"])
                sniffer = FakeSniffer.instance
                started_again = monitor.start("test0")
                self.assertTrue(started_again["running"])
                self.assertIs(FakeSniffer.instance, sniffer)
                with self.assertRaisesRegex(RuntimeError, "already running on test0"):
                    monitor.start("test1")
                self.assertIs(FakeSniffer.instance, sniffer)
                for destination in ("10.0.0.2", "10.0.0.3", "10.0.0.4"):
                    FakeSniffer.instance.callback(
                        IP(src="10.0.0.20", dst=destination) / TCP(dport=445, flags="S")
                    )
                stopped = monitor.stop()
            self.assertFalse(stopped["running"])
            self.assertEqual(stopped["packets_seen"], 3)
            self.assertEqual(stopped["detections_created"], 1)
            incidents = store.list_incidents()
            self.assertEqual(len(incidents), 1)
            self.assertEqual(incidents[0]["type"], "lateral_movement")

    def test_live_detection_persists_matching_threat_intel(self):
        from scapy.layers.inet import IP, TCP

        class FakeSniffer:
            instance = None
            def __init__(self, **kwargs):
                self.callback = kwargs["prn"]
                self.running = False
                self.exception = None
                FakeSniffer.instance = self
            def start(self):
                self.running = True
            def stop(self):
                self.running = False

        with tempfile.TemporaryDirectory() as directory:
            store = IncidentStore(Path(directory) / "live.sqlite3")
            intel = ThreatIntelStore(store.database_path, incident_store=store)
            intel.import_indicators([{
                "type": "ip", "value": "10.0.0.20", "source": "test-feed",
                "confidence": 95, "severity": "high",
            }])
            monitor = LiveTrafficMonitor(store, indicator_matcher=intel.match_incident)
            with patch("scapy.all.AsyncSniffer", FakeSniffer), patch(
                "live_monitor.list_capture_interfaces",
                return_value=[{"name": "test0", "description": "Test"}],
            ):
                monitor.start("test0")
                for destination in ("10.0.0.2", "10.0.0.3", "10.0.0.4"):
                    FakeSniffer.instance.callback(
                        IP(src="10.0.0.20", dst=destination) / TCP(dport=445, flags="S")
                    )

            incident = store.list_incidents()[0]
            matches = incident["evidence"]["observations"][0]["threat_intel_matches"]
            self.assertEqual([(item["type"], item["value"]) for item in matches], [
                ("ip", "10.0.0.20"),
            ])

    def test_live_detection_survives_threat_intel_lookup_failure(self):
        from live_monitor import DetectionWindowEngine

        with tempfile.TemporaryDirectory() as directory:
            store = IncidentStore(Path(directory) / "live.sqlite3")
            monitor = LiveTrafficMonitor(
                store,
                indicator_matcher=Mock(side_effect=RuntimeError("IOC database unavailable")),
            )
            monitor._engine = DetectionWindowEngine(lateral_threshold=1, dos_threshold=999)
            observation = {
                "source_ip": "10.0.0.20", "destination_ip": "10.0.0.2",
                "protocol": "TCP", "destination_port": 445, "tcp_syn": True,
                "packet_bytes": 64,
            }
            with patch("live_monitor.packet_observation", return_value=observation):
                monitor._on_packet(object())

            status = monitor.status()
            incidents = store.list_incidents()
            self.assertEqual(len(incidents), 1)
            self.assertEqual(status["ingest_errors"], 1)
            self.assertIn("Threat-intelligence enrichment failed", status["last_error"])

    def test_invalid_interface_is_rejected_before_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor = LiveTrafficMonitor(IncidentStore(Path(directory) / "test.sqlite3"))
            with patch("live_monitor.list_capture_interfaces", return_value=[{"name": "valid0", "description": "Valid"}]):
                with patch("scapy.all.AsyncSniffer") as sniffer:
                    with self.assertRaises(ValueError):
                        monitor.start("invalid0")
                    sniffer.assert_not_called()


    def test_ipv6_tcp_packet_is_normalized_without_payload(self):
        from scapy.layers.inet6 import IPv6
        from scapy.layers.inet import TCP
        from scapy.packet import Raw
        packet = IPv6(src="fd00::10", dst="fd00::20") / TCP(dport=443, flags="S") / Raw(load=b"secret")
        result = packet_observation(packet)
        self.assertEqual(result["ip_version"], 6)
        self.assertEqual(result["source_ip"], "fd00::10")
        self.assertEqual(result["destination_ip"], "fd00::20")
        self.assertEqual(result["protocol"], "TCP")
        self.assertEqual(result["destination_port"], 443)
        self.assertTrue(result["tcp_syn"])
        self.assertNotIn("secret", str(result))

    def test_ipv6_ula_fanout_is_detected_as_internal_activity(self):
        engine = DetectionWindowEngine(lateral_threshold=3, dos_threshold=999)
        results = []
        for t, destination in enumerate(("fd00::2", "fd00::3", "fd00::4")):
            results.extend(engine.process({
                "source_ip": "fd00::20", "destination_ip": destination,
                "protocol": "TCP", "destination_port": 445, "tcp_syn": True,
                "packet_bytes": 70,
            }, now=t))
        self.assertEqual([item["type"] for item in results], ["lateral_movement"])

    def test_ipv6_global_addresses_are_not_treated_as_internal_fanout(self):
        engine = DetectionWindowEngine(lateral_threshold=2, dos_threshold=999)
        results = []
        for t, destination in enumerate(("2001:4860:4860::8888", "2606:4700:4700::1111")):
            results.extend(engine.process({
                "source_ip": "2001:4860:4860::8844", "destination_ip": destination,
                "protocol": "TCP", "destination_port": 443, "tcp_syn": True,
                "packet_bytes": 70,
            }, now=t))
        self.assertFalse(any(item["type"] == "lateral_movement" for item in results))

if __name__ == "__main__":
    unittest.main()
