import scapy.all as scapy

def sniff_packets(interface):
    scapy.sniff(iface=interface, store=False, prn=process_packet)

def process_packet(packet):
    print(packet.summary())

if __name__ == "__main__":
    interface = input("Enter the interface to sniff (e.g., eth0, wlan0): ")
    sniff_packets(interface)
