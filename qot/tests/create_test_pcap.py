"""Script to create a minimal test PCAP file."""

from scapy.all import IP, UDP, DNS, DNSQR, TCP, wrpcap
from pathlib import Path


def create_test_pcap():
    """Create a minimal PCAP with DNS and TCP packets."""
    packets = []

    # DNS query packet
    dns_query = (
        IP(src="192.168.1.10", dst="8.8.8.8") /
        UDP(sport=12345, dport=53) /
        DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    packets.append(dns_query)

    # DNS response packet
    dns_response = (
        IP(src="8.8.8.8", dst="192.168.1.10") /
        UDP(sport=53, dport=12345) /
        DNS(
            id=dns_query[DNS].id,
            qr=1,
            aa=0,
            rcode=0,
            qd=DNSQR(qname="example.com"),
            an=DNSQR(qname="example.com", type="A", rdata="93.184.216.34")
        )
    )
    packets.append(dns_response)

    # TCP SYN packet
    tcp_syn = IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=54321, dport=80, flags="S", seq=1000)
    packets.append(tcp_syn)

    # TCP SYN-ACK packet
    tcp_synack = IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=80, dport=54321, flags="SA", seq=2000, ack=1001)
    packets.append(tcp_synack)

    # TCP ACK packet
    tcp_ack = IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=54321, dport=80, flags="A", seq=1001, ack=2001)
    packets.append(tcp_ack)

    # Output path
    pcap_dir = Path(__file__).parent.parent / "pcaps"
    pcap_dir.mkdir(exist_ok=True)

    pcap_path = pcap_dir / "mini.pcap"

    # Write PCAP
    wrpcap(str(pcap_path), packets)

    print(f"Created test PCAP: {pcap_path}")
    print(f"Packets: {len(packets)}")


if __name__ == "__main__":
    create_test_pcap()
