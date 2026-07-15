package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.ScanContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class OpenPortScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(OpenPortScanner.class);

    private static final int CONNECT_TIMEOUT_MS = 1500;
    private static final int THREAD_POOL_SIZE = 200;
    private static final int PORT_RANGE_START = 1;
    private static final int PORT_RANGE_END = 10000;
    private static final int BANNER_READ_TIMEOUT_MS = 1500;
    private static final int BANNER_MAX_BYTES = 512;
    private static final int OVERALL_TIMEOUT_SEC = 120;

    private static final Map<Integer, PortInfo> KNOWN_PORTS = new HashMap<>();

    static {
        add(21, "FTP", Severity.HIGH);
        add(22, "SSH", Severity.HIGH);
        add(23, "Telnet", Severity.CRITICAL);
        add(25, "SMTP", Severity.LOW);
        add(53, "DNS", Severity.LOW);
        add(69, "TFTP", Severity.MEDIUM);
        add(80, "HTTP", Severity.LOW);
        add(81, "HTTP-Alt", Severity.MEDIUM);
        add(88, "Kerberos", Severity.MEDIUM);
        add(110, "POP3", Severity.LOW);
        add(111, "RPC", Severity.MEDIUM);
        add(135, "MSRPC", Severity.HIGH);
        add(139, "NetBIOS", Severity.HIGH);
        add(143, "IMAP", Severity.LOW);
        add(161, "SNMP", Severity.HIGH);
        add(162, "SNMP-Trap", Severity.LOW);
        add(389, "LDAP", Severity.HIGH);
        add(443, "HTTPS", Severity.LOW);
        add(445, "SMB", Severity.HIGH);
        add(465, "SMTPS", Severity.LOW);
        add(500, "IKE", Severity.MEDIUM);
        add(514, "Syslog", Severity.MEDIUM);
        add(587, "SMTP-Submission", Severity.LOW);
        add(593, "MSRPC-HTTPS", Severity.MEDIUM);
        add(636, "LDAPS", Severity.MEDIUM);
        add(993, "IMAPS", Severity.LOW);
        add(995, "POP3S", Severity.LOW);
        add(1080, "SOCKS-Proxy", Severity.MEDIUM);
        add(1194, "OpenVPN", Severity.MEDIUM);
        add(1352, "Lotus-Notes", Severity.MEDIUM);
        add(1433, "MSSQL", Severity.HIGH);
        add(1434, "MSSQL-Monitor", Severity.MEDIUM);
        add(1521, "Oracle-DB", Severity.HIGH);
        add(1701, "L2TP", Severity.MEDIUM);
        add(1723, "PPTP", Severity.MEDIUM);
        add(1883, "MQTT", Severity.MEDIUM);
        add(2049, "NFS", Severity.HIGH);
        add(2082, "cPanel", Severity.MEDIUM);
        add(2083, "cPanel-SSL", Severity.MEDIUM);
        add(2181, "ZooKeeper", Severity.MEDIUM);
        add(2375, "Docker-TCP", Severity.CRITICAL);
        add(2376, "Docker-TLS", Severity.MEDIUM);
        add(2424, "OrientDB", Severity.MEDIUM);
        add(2480, "OrientDB-Web", Severity.MEDIUM);
        add(3000, "Dev-Server", Severity.MEDIUM);
        add(3128, "Squid-Proxy", Severity.MEDIUM);
        add(3260, "iSCSI", Severity.HIGH);
        add(3306, "MySQL", Severity.CRITICAL);
        add(3389, "RDP", Severity.HIGH);
        add(3478, "STUN/TURN", Severity.LOW);
        add(3689, "DAAP", Severity.LOW);
        add(3690, "SVN", Severity.MEDIUM);
        add(4000, "ICQ", Severity.LOW);
        add(4045, "NFS-Lockd", Severity.MEDIUM);
        add(4443, "HTTPS-Alt", Severity.MEDIUM);
        add(4500, "IPsec-NAT-T", Severity.MEDIUM);
        add(4567, "Sinatra", Severity.MEDIUM);
        add(4646, "Openfire-Admin", Severity.MEDIUM);
        add(4848, "GlassFish-Admin", Severity.MEDIUM);
        add(5000, "Dev-Server", Severity.MEDIUM);
        add(5001, "Dev-Server-Alt", Severity.MEDIUM);
        add(5002, "Dev-Server-Alt", Severity.MEDIUM);
        add(5040, "OrientDB-Alt", Severity.MEDIUM);
        add(5060, "SIP", Severity.MEDIUM);
        add(5222, "XMPP", Severity.LOW);
        add(5353, "mDNS", Severity.LOW);
        add(5432, "PostgreSQL", Severity.CRITICAL);
        add(5555, "Android-ADB", Severity.CRITICAL);
        add(5601, "Kibana", Severity.MEDIUM);
        add(5672, "RabbitMQ", Severity.HIGH);
        add(5800, "VNC-HTTP", Severity.HIGH);
        add(5900, "VNC", Severity.HIGH);
        add(5901, "VNC-Alt", Severity.HIGH);
        add(5984, "CouchDB", Severity.HIGH);
        add(6000, "X11", Severity.HIGH);
        add(6080, "vSphere-Web", Severity.MEDIUM);
        add(6379, "Redis", Severity.CRITICAL);
        add(6443, "Kubernetes-API", Severity.HIGH);
        add(6580, "Parsec", Severity.LOW);
        add(6789, "IBM-Namespace", Severity.MEDIUM);
        add(7001, "WebLogic", Severity.HIGH);
        add(7002, "WebLogic-SSL", Severity.HIGH);
        add(7070, "WebSphere", Severity.HIGH);
        add(7077, "Spark-Master", Severity.MEDIUM);
        add(8000, "HTTP-Alt", Severity.MEDIUM);
        add(8001, "HTTP-Alt", Severity.MEDIUM);
        add(8005, "Tomcat-Shutdown", Severity.HIGH);
        add(8009, "Tomcat-AJP", Severity.HIGH);
        add(8080, "HTTP-Proxy", Severity.MEDIUM);
        add(8081, "HTTP-Alt", Severity.MEDIUM);
        add(8082, "HTTP-Alt", Severity.MEDIUM);
        add(8083, "HTTP-Alt", Severity.MEDIUM);
        add(8084, "HTTP-Alt", Severity.MEDIUM);
        add(8085, "HTTP-Alt", Severity.MEDIUM);
        add(8086, "InfluxDB-HTTPS", Severity.MEDIUM);
        add(8087, "HTTP-Alt", Severity.MEDIUM);
        add(8088, "HTTP-Alt", Severity.MEDIUM);
        add(8089, "HTTP-Alt/Splunkd", Severity.MEDIUM);
        add(8090, "HTTP-Alt", Severity.MEDIUM);
        add(8091, "Couchbase-Web", Severity.MEDIUM);
        add(8092, "Couchbase-API", Severity.MEDIUM);
        add(8140, "Puppet", Severity.MEDIUM);
        add(8200, "Vault", Severity.HIGH);
        add(8220, "Vault-Alt", Severity.HIGH);
        add(8332, "Bitcoin", Severity.LOW);
        add(8333, "Bitcoin-Test", Severity.LOW);
        add(8400, "Commvault", Severity.MEDIUM);
        add(8443, "HTTPS-Alt", Severity.MEDIUM);
        add(8444, "HTTPS-Alt", Severity.MEDIUM);
        add(8500, "Consul", Severity.MEDIUM);
        add(8600, "Consul-DNS", Severity.MEDIUM);
        add(8649, "Ganglia", Severity.LOW);
        add(8686, "Sun-RPC", Severity.MEDIUM);
        add(8786, "Python-RPC", Severity.LOW);
        add(8787, "Python-Debug", Severity.MEDIUM);
        add(8888, "HTTP-Alt", Severity.MEDIUM);
        add(8889, "HTTP-Alt", Severity.MEDIUM);
        add(8983, "Solr", Severity.HIGH);
        add(9000, "App-Server", Severity.MEDIUM);
        add(9001, "App-Server-Alt", Severity.MEDIUM);
        add(9042, "Cassandra", Severity.CRITICAL);
        add(9043, "WebSphere-Admin", Severity.HIGH);
        add(9060, "WebSphere-Console", Severity.MEDIUM);
        add(9090, "Cockpit", Severity.MEDIUM);
        add(9092, "Kafka", Severity.MEDIUM);
        add(9100, "JetDirect", Severity.MEDIUM);
        add(9160, "Cassandra-Thrift", Severity.HIGH);
        add(9200, "Elasticsearch", Severity.HIGH);
        add(9300, "Elasticsearch-Cluster", Severity.HIGH);
        add(9418, "Git", Severity.LOW);
        add(9443, "HTTPS-Alt", Severity.MEDIUM);
        add(9444, "HTTPS-Alt", Severity.MEDIUM);
        add(9600, "Logstash", Severity.MEDIUM);
        add(9876, "HTTP-Alt", Severity.MEDIUM);
        add(9898, "SAP-Router", Severity.MEDIUM);
        add(9999, "App-Server", Severity.MEDIUM);
        add(10000, "Webmin", Severity.HIGH);
        add(10001, "Webmin-Alt", Severity.HIGH);
        add(10050, "Zabbix-Agent", Severity.MEDIUM);
        add(10051, "Zabbix-Server", Severity.HIGH);
        add(10101, "NetLinx", Severity.MEDIUM);
        add(10113, "NetIQ", Severity.MEDIUM);
        add(10115, "NetIQ-Alt", Severity.MEDIUM);
        add(10250, "Kubelet-API", Severity.CRITICAL);
        add(10255, "Kubelet-ReadOnly", Severity.CRITICAL);
        add(10389, "Apache-DS-Alt", Severity.MEDIUM);
        add(10443, "HTTPS-Alt", Severity.MEDIUM);
        add(10514, "Syslog-TLS", Severity.MEDIUM);
        add(10800, "Atlassian", Severity.MEDIUM);
        add(10911, "Cisco", Severity.MEDIUM);
        add(11000, "Oracle-OVM", Severity.MEDIUM);
        add(11211, "Memcached", Severity.CRITICAL);
        add(11214, "Memcached-SSL", Severity.HIGH);
        add(11371, "OpenPGP-Keyserver", Severity.LOW);
        add(11433, "MSSQL-Alt", Severity.HIGH);
        add(12000, "IBM-WebSphere", Severity.MEDIUM);
        add(12345, "NetBus", Severity.CRITICAL);
        add(13306, "MySQL-Alt", Severity.CRITICAL);
        add(13307, "MySQL-Alt", Severity.HIGH);
        add(13579, "Pentaho", Severity.LOW);
        add(14000, "SAP-Dispatcher", Severity.MEDIUM);
        add(14141, "BMC-Remedy", Severity.MEDIUM);
        add(14441, "VNC-HTTP-Alt", Severity.HIGH);
        add(14442, "VNC-Alt", Severity.HIGH);
        add(15000, "SAP-Gateway", Severity.MEDIUM);
        add(15001, "SAP-Gateway-Alt", Severity.MEDIUM);
        add(15672, "RabbitMQ-Admin", Severity.HIGH);
        add(16010, "HBase-Master", Severity.MEDIUM);
        add(16020, "HBase-Region", Severity.MEDIUM);
        add(16030, "HBase-Region-Alt", Severity.MEDIUM);
        add(16111, "Cisco-Phone", Severity.MEDIUM);
        add(16379, "Redis-Alt", Severity.CRITICAL);
        add(16509, "oVirt", Severity.MEDIUM);
        add(16649, "Movember", Severity.LOW);
        add(17000, "SAP-Hybris", Severity.MEDIUM);
        add(18080, "HTTP-Alt", Severity.MEDIUM);
        add(18081, "HTTP-Alt", Severity.MEDIUM);
        add(18082, "HTTP-Alt", Severity.MEDIUM);
        add(18090, "HTTP-Alt", Severity.MEDIUM);
        add(18101, "SAP-Alt", Severity.MEDIUM);
        add(18102, "SAP-Alt", Severity.MEDIUM);
        add(18200, "SAP-Alt", Severity.MEDIUM);
        add(18443, "HTTPS-Alt", Severity.MEDIUM);
        add(18686, "Sun-RPC-Alt", Severity.MEDIUM);
        add(18777, "ZooKeeper-Alt", Severity.MEDIUM);
        add(19000, "App-Server", Severity.MEDIUM);
        add(19101, "SAP-Alt", Severity.MEDIUM);
        add(19200, "Search-Alt", Severity.MEDIUM);
        add(19283, "Kibana-Alt", Severity.MEDIUM);
        add(19300, "App-Server", Severity.MEDIUM);
        add(19350, "SAP-Alt", Severity.MEDIUM);
        add(19444, "Jolokia", Severity.MEDIUM);
        add(19638, "Eclipse-Mosquitto", Severity.MEDIUM);
        add(19999, "Netdata", Severity.MEDIUM);
        add(20000, "App-Server", Severity.MEDIUM);
        add(20001, "App-Server-Alt", Severity.MEDIUM);
        add(20002, "App-Server-Alt", Severity.MEDIUM);
        add(20003, "App-Server-Alt", Severity.MEDIUM);
        add(20550, "ClearDB", Severity.MEDIUM);
        add(20808, "Asterisk-Alt", Severity.MEDIUM);
        add(20810, "Asterisk-Alt", Severity.MEDIUM);
        add(21000, "App-Server", Severity.MEDIUM);
        add(21025, "McMyAdmin", Severity.MEDIUM);
        add(21306, "MySQL-Alt", Severity.HIGH);
        add(21307, "MySQL-Alt", Severity.HIGH);
        add(21509, "App-Server", Severity.MEDIUM);
        add(21810, "ZooKeeper-Alt", Severity.MEDIUM);
        add(22000, "App-Server", Severity.MEDIUM);
        add(22125, "App-Server", Severity.MEDIUM);
        add(22222, "App-Server", Severity.MEDIUM);
        add(23000, "App-Server", Severity.MEDIUM);
        add(23001, "App-Server-Alt", Severity.MEDIUM);
        add(23306, "MySQL-Alt", Severity.HIGH);
        add(24000, "App-Server", Severity.MEDIUM);
        add(24242, "App-Server", Severity.MEDIUM);
        add(24243, "App-Server-Alt", Severity.MEDIUM);
        add(24244, "App-Server-Alt", Severity.MEDIUM);
        add(24245, "App-Server-Alt", Severity.MEDIUM);
        add(24306, "MySQL-Alt", Severity.HIGH);
        add(24444, "App-Server", Severity.MEDIUM);
        add(24445, "App-Server-Alt", Severity.MEDIUM);
        add(24554, "MQTT-SSL", Severity.MEDIUM);
        add(24800, "Synergy", Severity.MEDIUM);
        add(25000, "App-Server", Severity.MEDIUM);
        add(25565, "Minecraft", Severity.LOW);
        add(26000, "App-Server", Severity.MEDIUM);
        add(26257, "CockroachDB", Severity.HIGH);
        add(26379, "Redis-Sentinel", Severity.CRITICAL);
        add(26479, "Redis-Sentinel-Alt", Severity.CRITICAL);
        add(27000, "FlexLM", Severity.MEDIUM);
        add(27001, "FlexLM-Alt", Severity.MEDIUM);
        add(27017, "MongoDB", Severity.CRITICAL);
        add(27018, "MongoDB-Shard", Severity.HIGH);
        add(27019, "MongoDB-Config", Severity.HIGH);
        add(27306, "MySQL-Alt", Severity.HIGH);
        add(27500, "Kibana-Alt", Severity.MEDIUM);
        add(27888, "App-Server", Severity.MEDIUM);
        add(28017, "MongoDB-Web", Severity.HIGH);
        add(28281, "App-Server", Severity.MEDIUM);
        add(30000, "App-Server", Severity.MEDIUM);
        add(30100, "SAP-Alt", Severity.MEDIUM);
        add(30303, "Ethereum", Severity.LOW);
        add(30704, "App-Server", Severity.MEDIUM);
        add(31337, "BackOrifice", Severity.CRITICAL);
        add(31415, "App-Server", Severity.MEDIUM);
        add(32000, "App-Server", Severity.MEDIUM);
        add(32261, "App-Server", Severity.MEDIUM);
        add(32400, "Plex", Severity.MEDIUM);
        add(32469, "Plex-Alt", Severity.MEDIUM);
        add(32764, "Backdoor", Severity.CRITICAL);
        add(32768, "Filenet", Severity.MEDIUM);
        add(33848, "App-Server", Severity.MEDIUM);
        add(34000, "App-Server", Severity.MEDIUM);
        add(34197, "Factorio", Severity.LOW);
        add(35000, "App-Server", Severity.MEDIUM);
        add(35357, "Keystone", Severity.MEDIUM);
        add(36000, "App-Server", Severity.MEDIUM);
        add(37017, "MongoDB-Alt", Severity.CRITICAL);
        add(37777, "App-Server", Severity.MEDIUM);
        add(38000, "App-Server", Severity.MEDIUM);
        add(38883, "App-Server", Severity.MEDIUM);
        add(39000, "App-Server", Severity.MEDIUM);
        add(39681, "App-Server", Severity.MEDIUM);
        add(40000, "App-Server", Severity.MEDIUM);
        add(40909, "App-Server", Severity.MEDIUM);
        add(41010, "App-Server", Severity.MEDIUM);
        add(41111, "App-Server", Severity.MEDIUM);
        add(41797, "App-Server", Severity.MEDIUM);
        add(42113, "App-Server", Severity.MEDIUM);
        add(42114, "App-Server-Alt", Severity.MEDIUM);
        add(43000, "App-Server", Severity.MEDIUM);
        add(43110, "ZeroNet", Severity.MEDIUM);
        add(43578, "App-Server", Severity.MEDIUM);
        add(44000, "App-Server", Severity.MEDIUM);
        add(44306, "MySQL-Alt", Severity.HIGH);
        add(44444, "App-Server", Severity.MEDIUM);
        add(44818, "CIP", Severity.MEDIUM);
        add(45000, "App-Server", Severity.MEDIUM);
        add(45306, "MySQL-Alt", Severity.HIGH);
        add(45555, "App-Server", Severity.MEDIUM);
        add(45678, "App-Server", Severity.MEDIUM);
        add(45824, "App-Server", Severity.MEDIUM);
        add(45937, "App-Server", Severity.MEDIUM);
        add(46000, "App-Server", Severity.MEDIUM);
        add(46306, "MySQL-Alt", Severity.HIGH);
        add(47000, "App-Server", Severity.MEDIUM);
        add(48080, "HTTP-Alt", Severity.MEDIUM);
        add(48306, "MySQL-Alt", Severity.HIGH);
        add(49000, "App-Server", Severity.MEDIUM);
        add(49152, "Windows-RPC", Severity.MEDIUM);
        add(49153, "Windows-RPC", Severity.MEDIUM);
        add(49154, "Windows-RPC", Severity.MEDIUM);
        add(49155, "Windows-RPC", Severity.MEDIUM);
        add(49156, "Windows-RPC", Severity.MEDIUM);
        add(49157, "Windows-RPC", Severity.MEDIUM);
        add(49158, "Windows-RPC", Severity.MEDIUM);
        add(49159, "Windows-RPC", Severity.MEDIUM);
        add(49160, "Windows-RPC", Severity.MEDIUM);
        add(49161, "Windows-RPC", Severity.MEDIUM);
        add(49162, "Windows-RPC", Severity.MEDIUM);
        add(49163, "Windows-RPC", Severity.MEDIUM);
        add(49164, "Windows-RPC", Severity.MEDIUM);
        add(49165, "Windows-RPC", Severity.MEDIUM);
        add(49166, "Windows-RPC", Severity.MEDIUM);
        add(49167, "Windows-RPC", Severity.MEDIUM);
        add(49168, "Windows-RPC", Severity.MEDIUM);
        add(49169, "Windows-RPC", Severity.MEDIUM);
        add(49170, "Windows-RPC", Severity.MEDIUM);
        add(49171, "Windows-RPC", Severity.MEDIUM);
        add(49172, "Windows-RPC", Severity.MEDIUM);
        add(49173, "Windows-RPC", Severity.MEDIUM);
        add(49174, "Windows-RPC", Severity.MEDIUM);
        add(49175, "Windows-RPC", Severity.MEDIUM);
        add(49176, "Windows-RPC", Severity.MEDIUM);
        add(50000, "SAP-Dispatcher", Severity.MEDIUM);
        add(50001, "SAP-Server", Severity.MEDIUM);
        add(50010, "Hadoop-DataNode", Severity.MEDIUM);
        add(50020, "Hadoop-IPC", Severity.MEDIUM);
        add(50030, "Hadoop-JobTracker", Severity.MEDIUM);
        add(50060, "Hadoop-TaskTracker", Severity.MEDIUM);
        add(50070, "Hadoop-NameNode", Severity.MEDIUM);
        add(50075, "Hadoop-DataNode-Web", Severity.MEDIUM);
        add(50090, "Hadoop-SecondaryNN", Severity.MEDIUM);
        add(50100, "SAP-Alt", Severity.MEDIUM);
        add(50200, "SAP-Alt", Severity.MEDIUM);
        add(50300, "SAP-Alt", Severity.MEDIUM);
        add(50389, "Apache-DS", Severity.MEDIUM);
        add(50400, "SAP-Alt", Severity.MEDIUM);
        add(51106, "App-Server", Severity.MEDIUM);
        add(52000, "App-Server", Severity.MEDIUM);
        add(52137, "App-Server", Severity.MEDIUM);
        add(52428, "App-Server", Severity.MEDIUM);
        add(53413, "Backdoor-Dnsmasq", Severity.CRITICAL);
        add(54006, "App-Server", Severity.MEDIUM);
        add(54306, "MySQL-Alt", Severity.HIGH);
        add(54328, "App-Server", Severity.MEDIUM);
        add(55000, "App-Server", Severity.MEDIUM);
        add(55055, "App-Server", Severity.MEDIUM);
        add(55553, "App-Server", Severity.MEDIUM);
        add(55554, "App-Server-Alt", Severity.MEDIUM);
        add(55600, "App-Server", Severity.MEDIUM);
        add(56000, "App-Server", Severity.MEDIUM);
        add(56733, "App-Server", Severity.MEDIUM);
        add(57000, "App-Server", Severity.MEDIUM);
        add(57176, "App-Server", Severity.MEDIUM);
        add(58000, "App-Server", Severity.MEDIUM);
        add(58306, "MySQL-Alt", Severity.HIGH);
        add(58511, "App-Server", Severity.MEDIUM);
        add(59000, "App-Server", Severity.MEDIUM);
        add(59195, "App-Server", Severity.MEDIUM);
        add(59306, "MySQL-Alt", Severity.HIGH);
        add(60000, "App-Server", Severity.MEDIUM);
        add(60001, "App-Server", Severity.MEDIUM);
        add(60020, "HBase-Master-Alt", Severity.MEDIUM);
        add(60030, "HBase-Region-Alt", Severity.MEDIUM);
        add(60050, "App-Server", Severity.MEDIUM);
        add(60100, "App-Server", Severity.MEDIUM);
        add(60306, "MySQL-Alt", Severity.HIGH);
        add(61000, "App-Server", Severity.MEDIUM);
        add(61306, "MySQL-Alt", Severity.HIGH);
        add(61616, "ActiveMQ", Severity.HIGH);
        add(61613, "ActiveMQ-STOMP", Severity.MEDIUM);
        add(61614, "ActiveMQ-WS", Severity.MEDIUM);
        add(62078, "iPhone-Sync", Severity.LOW);
        add(62306, "MySQL-Alt", Severity.HIGH);
        add(63006, "MySQL-Alt", Severity.HIGH);
        add(64006, "MySQL-Alt", Severity.HIGH);
        add(64306, "MySQL-Alt", Severity.HIGH);
        add(65006, "MySQL-Alt", Severity.HIGH);
        add(65306, "MySQL-Alt", Severity.HIGH);
        add(65535, "Unknown", Severity.LOW);
    }

    private static void add(int port, String service, Severity severity) {
        KNOWN_PORTS.put(port, new PortInfo(service, severity));
    }

    @Override
    public String getName() {
        return "Open Port Scan";
    }

    @Override
    public String getCategoryKey() {
        return Category.NETWORK;
    }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();
        String host = extractHost(targetUrl);

        if (host == null || host.isEmpty()) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.INFO,
                    "Could not extract host from URL",
                    "Failed to parse hostname from: " + targetUrl,
                    targetUrl, "URL parse error",
                    "Provide a valid URL with a hostname."
            ));
            return findings;
        }

        log.info("Starting comprehensive port scan on {} (ports {}-{})",
                host, PORT_RANGE_START, PORT_RANGE_END);

        int totalPorts = PORT_RANGE_END - PORT_RANGE_START + 1;
        ConcurrentLinkedQueue<Finding> openPorts = new ConcurrentLinkedQueue<>();
        CountDownLatch latch = new CountDownLatch(totalPorts);
        AtomicInteger scanCount = new AtomicInteger(0);

        for (int port = PORT_RANGE_START; port <= PORT_RANGE_END; port++) {
            int currentPort = port;
            Thread.startVirtualThread(() -> {
                try {
                    Finding f = scanPort(host, currentPort);
                    if (f != null) {
                        openPorts.add(f);
                    }
                } catch (Exception e) {
                    log.trace("Port scan failed for {}:{}: {}", host, currentPort, e.getMessage());
                } finally {
                    int scanned = scanCount.incrementAndGet();
                    latch.countDown();
                    if (scanned % 1000 == 0 || scanned == totalPorts) {
                        log.info("Port scan progress: {}/{} ports scanned on {}",
                                scanned, totalPorts, host);
                    }
                }
            });
        }

        try {
            if (!latch.await(OVERALL_TIMEOUT_SEC, TimeUnit.SECONDS)) {
                log.warn("Port scan timed out after {} seconds on {} (scanned {}/{})",
                        OVERALL_TIMEOUT_SEC, host, scanCount.get(), totalPorts);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("Port scan interrupted on {}", host);
        }

        findings.addAll(openPorts);

        log.info("Port scan complete on {}: {} open ports found out of {} scanned",
                host, findings.size(), scanCount.get());

        if (findings.isEmpty()) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.INFO,
                    "No open ports detected",
                    "No open ports were found on " + host
                            + " in the range " + PORT_RANGE_START + "-" + PORT_RANGE_END + ".",
                    targetUrl,
                    "All " + scanCount.get() + " ports were scanned and responded with connection refused or timeout.",
                    "This is generally good, but verify firewall rules are correctly configured."
            ));
        }

        return findings;
    }

    private Finding scanPort(String host, int port) {
        PortInfo known = KNOWN_PORTS.get(port);
        String serviceName = known != null ? known.service() : "Unknown";
        Severity severity = known != null ? known.severity() : Severity.LOW;

        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);

            String banner = grabBanner(host, port);

            String evidence = "Port " + port + "/tcp is open";
            if (banner != null && !banner.isEmpty()) {
                evidence += "\nBanner: " + banner;
            }

            return new Finding(
                    getName(), getCategoryKey(), severity,
                    "Open port: " + port + "/tcp (" + serviceName + ")",
                    "Port " + port + " is accepting TCP connections on " + host
                            + ". Service: " + serviceName + ".",
                    "tcp://" + host + ":" + port,
                    evidence,
                    remediation(severity, serviceName, port)
            );
        } catch (IOException e) {
            return null;
        }
    }

    private String grabBanner(String host, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(BANNER_READ_TIMEOUT_MS);

            byte[] buffer = new byte[BANNER_MAX_BYTES];
            int bytesRead = socket.getInputStream().read(buffer);

            if (bytesRead > 0) {
                return new String(buffer, 0, bytesRead, java.nio.charset.StandardCharsets.UTF_8)
                        .replaceAll("[\\x00-\\x09\\x0B\\x0C\\x0E-\\x1F]", " ")
                        .trim();
            }
        } catch (IOException e) {
            log.trace("Banner grab failed for {}:{}", host, port);
        }
        return null;
    }

    private String extractHost(String targetUrl) {
        try {
            URI uri = URI.create(targetUrl);
            String host = uri.getHost();
            if (host != null) {
                return host;
            }
        } catch (IllegalArgumentException e) {
            log.debug("URI parse failed for {}", targetUrl);
        }

        String stripped = targetUrl
                .replaceFirst("^https?://", "")
                .replaceFirst("/.*", "")
                .replaceFirst(":\\d+$", "");
        return stripped.isEmpty() ? null : stripped;
    }

    private String remediation(Severity severity, String serviceName, int port) {
        return switch (port) {
            case 23 -> "Disable Telnet. Use SSH (port 22) for remote access.";
            case 3306, 13306, 23306, 24306, 27306, 44306, 45306, 46306, 48306, 54306, 58306, 59306, 60306, 61306, 62306, 63006, 64006, 64306, 65006, 65306 ->
                    "Restrict database port to authorized hosts via firewall. Never expose databases directly to the internet.";
            case 5432 -> "Restrict PostgreSQL to authorized hosts via firewall. Use SSL for connections.";
            case 27017, 37017 -> "Enable MongoDB authentication. Bind to localhost or use firewall rules.";
            case 6379, 16379, 26379, 26479 -> "Enable Redis authentication (requirepass). Bind to localhost or use firewall.";
            case 1433, 1434, 11433 -> "Restrict MSSQL via firewall. Use encrypted connections.";
            case 1521 -> "Restrict Oracle DB via firewall. Use secure authentication.";
            case 22 -> "Use key-based authentication. Disable root login. Implement fail2ban.";
            case 3389 -> "Use VPN for RDP access. Enable NLA. Use strong passwords.";
            case 5800, 5900, 5901, 14441, 14442 ->
                    "Restrict VNC via firewall. Use SSH tunneling for remote VNC access.";
            case 21 -> "Disable FTP. Use SFTP or SCP instead.";
            case 135, 139, 445 -> "Block SMB/NetBIOS from external networks. These are frequent attack targets.";
            case 161, 162 -> "Change default SNMP community strings. Use SNMPv3 with encryption.";
            case 389 -> "Use LDAPS (port 636) instead of plain LDAP. Enforce channel binding.";
            case 11211 -> "Memcached should not be exposed to the network. Bind to localhost and use firewall.";
            case 2375 -> "Disable unauthenticated Docker TCP access. Use TLS (port 2376) instead.";
            case 10250, 10255 -> "Restrict Kubelet API access. Disable anonymous authentication.";
            case 31337, 12345, 32764, 53413 ->
                    "This port is associated with known malware/backdoor tools. Investigate immediately.";
            case 5555 -> "Android ADB should not be exposed to the network. Disable USB debugging on production devices.";
            case 9042 -> "Restrict Cassandra access to authorized hosts. Enable authentication.";
            case 9200, 9300 -> "Restrict Elasticsearch to authorized hosts. Enable authentication and TLS.";
            case 61616, 61613 -> "Restrict ActiveMQ to authorized hosts. Enable authentication.";
            default -> {
                if (severity == Severity.CRITICAL || severity == Severity.HIGH) {
                    yield "Restrict access to this port via firewall rules. "
                            + "Only authorized sources should be able to reach this service.";
                }
                yield "Review if " + serviceName + " (port " + port + ") needs to be publicly accessible. "
                        + "Apply firewall rules to restrict access to authorized sources only.";
            }
        };
    }

    private record PortInfo(String service, Severity severity) {
    }
}
