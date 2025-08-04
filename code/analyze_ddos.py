import dpkt
import socket
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from collections import defaultdict

def analyze_pcap(file_path,window_size=100):
with open(file_path,'rb') as f:
pcap = dpkt.pcap.Reader(f)
packet_times=[]
ip_counts=defaultdict(int)

for timestamp, buf in pcap:
eth = dpkt.ethernet.Ethernet(buf)
if isinstance(eth.data , dpkt.ip.IP):
ip=eth.data
src_ip=socket.inet_ntoa(ip.src)
ip_counts[src_ip]+=1
packet_times.append(timestamp)

times = np.array(packet_times)
time_bins = np.arange(times.min(),times.max(),window_size)
packet_counts,_=np.histogram(times,bins=time_bins)

normalized_counts = (packet_counts - np.min(packet_counts))/(np.max(packet_counts) - np.min(packet_counts)) * 2 -1

return normalized_counts, ip_counts

def plot_results(normalized_counts):
plt.plot(normalized_counts, label="Traffic Balance Metric")
plt.xlabel("Time Windows")
plt.ylabel("Metric (-1 to 1)")
plt.title("DDos Traffic Analysis Over Time")
plt.legend()
plt.show()

if __name__=="__main__":
pcap_file = "/home/kali/Desktop/ddos-attack.pcap"
normalized_counts, ip_counts = analyze_pcap(pcap_file)

ip_df=pd.DataFrame(ip_counts.items(),columns=["IP","Packet_Count"])
ip_df=ip_df.sort_values(by="Packet_Count", ascending=False).head(10)
print("\nTop 10 source IPs:\n",ip_df)

plot_results(normalized_counts)