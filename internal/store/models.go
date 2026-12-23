package store

// Inbound represents a configured Xray listening port & protocol with attached clients.
type Inbound struct {
	ID               int64            `json:"id"`
	Remark           string           `json:"remark"`
	Enable           bool             `json:"enable"`
	Listen           string           `json:"listen"`
	Port             int              `json:"port"`
	Protocol         string           `json:"protocol"` // vless, vmess, trojan, shadowsocks, mixed, wireguard, dokodemo-door
	Tag              string           `json:"tag"`
	UpBytes          int64            `json:"upBytes"`
	DownBytes        int64            `json:"downBytes"`
	TotalBytes       int64            `json:"totalBytes"` // 0 = unlimited
	ExpiryTime       int64            `json:"expiryTime"` // Unix ms, 0 = never
	ProtocolSettings ProtocolSettings `json:"protocolSettings"`
	Stream           StreamSettings   `json:"stream"`
	Sniffing         SniffingSettings `json:"sniffing"`
	Clients          []Client         `json:"clients"`
	CreatedAt        int64            `json:"createdAt"`
	UpdatedAt        int64            `json:"updatedAt"`
}

type ProtocolSettings struct {
	// VLESS
	Decryption string   `json:"decryption,omitempty"` // default "none"
	Fallbacks  []Fallback `json:"fallbacks,omitempty"`

	// Shadowsocks
	Method   string `json:"method,omitempty"`   // aes-256-gcm, chacha20-ietf-poly1305, 2022-blake3-aes-256-gcm
	Password string `json:"password,omitempty"` // server key for SS-2022 or single-user SS
	Network  string `json:"network,omitempty"`  // tcp,udp

	// Mixed (SOCKS5 + HTTP)
	Auth string `json:"auth,omitempty"` // password or noauth
	UDP  bool   `json:"udp,omitempty"`

	// Dokodemo-door (port forward)
	TargetAddress string `json:"targetAddress,omitempty"`
	TargetPort    int    `json:"targetPort,omitempty"`
	FollowRedirect bool  `json:"followRedirect,omitempty"`

	// WireGuard
	WGSecretKey string   `json:"wgSecretKey,omitempty"`
	WGPublicKey string   `json:"wgPublicKey,omitempty"`
	WGMTU       int      `json:"wgMtu,omitempty"`
	WGPeers     []WGPeer `json:"wgPeers,omitempty"`
}

type Fallback struct {
	Name string `json:"name,omitempty"`
	Alpn string `json:"alpn,omitempty"`
	Path string `json:"path,omitempty"`
	Dest any    `json:"dest"`
	Xver int    `json:"xver,omitempty"`
}

type WGPeer struct {
	PublicKey    string   `json:"publicKey"`
	PreSharedKey string   `json:"preSharedKey,omitempty"`
	AllowedIPs   []string `json:"allowedIPs"`
	Remark       string   `json:"remark,omitempty"`
}

type StreamSettings struct {
	Network      string `json:"network"`                // tcp, ws, grpc, httpupgrade, xhttp
	Security     string `json:"security"`               // none, tls, reality
	ExternalHost string `json:"externalHost,omitempty"` // Bug-host / CDN domain override for share links
	ExternalPort int    `json:"externalPort,omitempty"` // Public port override (e.g. Cloudflare 443 -> origin port)

	// TCP
	TCPHeaderType string `json:"tcpHeaderType,omitempty"` // none, http
	TCPHost       string `json:"tcpHost,omitempty"`       // e.g. zoom.us
	TCPPath       string `json:"tcpPath,omitempty"`       // e.g. /

	// WebSocket
	WSPath string `json:"wsPath,omitempty"`
	WSHost string `json:"wsHost,omitempty"`

	// gRPC
	GRPCServiceName string `json:"grpcServiceName,omitempty"`
	GRPCMultiMode   bool   `json:"grpcMultiMode,omitempty"`

	// HTTPUpgrade
	HTTPUpgradePath string `json:"httpUpgradePath,omitempty"`
	HTTPUpgradeHost string `json:"httpUpgradeHost,omitempty"`

	// XHTTP / SplitHTTP
	XHTTPPath string `json:"xhttpPath,omitempty"`
	XHTTPHost string `json:"xhttpHost,omitempty"`
	XHTTPMode string `json:"xhttpMode,omitempty"` // auto, packet-up, stream-up

	// TLS
	TLSServerName    string   `json:"tlsServerName,omitempty"`
	TLSCertFile      string   `json:"tlsCertFile,omitempty"`
	TLSKeyFile       string   `json:"tlsKeyFile,omitempty"`
	TLSALPN          []string `json:"tlsAlpn,omitempty"`
	TLSFingerprint   string   `json:"tlsFingerprint,omitempty"` // chrome, firefox, safari, ios, randomized
	TLSAllowInsecure bool     `json:"tlsAllowInsecure,omitempty"`

	// XTLS-Reality
	RealityDest        string   `json:"realityDest,omitempty"`        // e.g. www.microsoft.com:443
	RealityServerNames []string `json:"realityServerNames,omitempty"` // e.g. ["www.microsoft.com"]
	RealityPrivateKey  string   `json:"realityPrivateKey,omitempty"`
	RealityPublicKey   string   `json:"realityPublicKey,omitempty"`
	RealityShortIds    []string `json:"realityShortIds,omitempty"`
	RealitySpiderX     string   `json:"realitySpiderX,omitempty"`
	RealityFingerprint string   `json:"realityFingerprint,omitempty"`
}

type SniffingSettings struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"` // ["http", "tls", "quic", "fakedns"]
	MetadataOnly bool     `json:"metadataOnly"`
	RouteOnly    bool     `json:"routeOnly"`
}

type Client struct {
	ID          int64  `json:"id"`
	InboundID   int64  `json:"inboundId"`
	Email       string `json:"email"`
	UUID        string `json:"uuid"`     // UUID for VLESS/VMess; username for Mixed
	Password    string `json:"password"` // Password for Trojan/Shadowsocks/Mixed
	Flow        string `json:"flow"`     // "", "xtls-rprx-vision"
	Enable      bool   `json:"enable"`
	LimitIP     int    `json:"limitIp"`    // 0 = unlimited concurrent IPs
	TotalBytes  int64  `json:"totalBytes"` // 0 = unlimited quota
	UpBytes     int64  `json:"upBytes"`
	DownBytes   int64  `json:"downBytes"`
	ExpiryTime  int64  `json:"expiryTime"` // 0 = never, >0 = Unix ms, <0 = Start-on-First-Use negative ms duration
	ResetDays   int    `json:"resetDays"`  // 0 = disabled, >0 = periodic auto-reset interval
	LastResetAt int64  `json:"lastResetAt"`
	SubID       string `json:"subId"`
	TgID        string `json:"tgId"`
	Comment     string `json:"comment"`
	CreatedAt   int64  `json:"createdAt"`
	UpdatedAt   int64  `json:"updatedAt"`
}

type RoutingConfig struct {
	LogLevel        string     `json:"logLevel"` // warning, info, error, none
	EnableAccessLog bool       `json:"enableAccessLog"`
	EnableDNSLog    bool       `json:"enableDnsLog"`
	DNSServers      []string   `json:"dnsServers"`
	BlockAds        bool       `json:"blockAds"`
	BlockBitTorrent bool       `json:"blockBitTorrent"`
	BlockPrivateIPs bool       `json:"blockPrivateIps"`
	BlockedDomains  []string   `json:"blockedDomains"`
	DirectDomains   []string   `json:"directDomains"`
	Warp            WarpConfig `json:"warp"`
	CustomRulesJSON string     `json:"customRulesJson"`
}

type WarpConfig struct {
	Enabled       bool     `json:"enabled"`
	PrivateKey    string   `json:"privateKey"`
	PeerPublicKey string   `json:"peerPublicKey"`
	Endpoint      string   `json:"endpoint"` // engage.cloudflareclient.com:2408
	IPv4          string   `json:"ipv4"`     // 172.16.0.2/32
	IPv6          string   `json:"ipv6"`
	Reserved      []int    `json:"reserved"`
	Domains       []string `json:"domains"` // e.g. ["geosite:netflix", "geosite:openai"]
}

type TelegramConfig struct {
	Enabled            bool   `json:"enabled"`
	BotToken           string `json:"botToken"`
	AdminChatID        string `json:"adminChatId"`
	NotifyLogin        bool   `json:"notifyLogin"`
	NotifyQuotaExpiry  bool   `json:"notifyQuotaExpiry"`
	DailyBackupHours   int    `json:"dailyBackupHours"` // 0 = off, e.g. 24 = daily .db backup to Telegram
}

type PanelConfig struct {
	ListenIP         string `json:"listenIp"`
	ListenPort       int    `json:"listenPort"`
	BasePath         string `json:"basePath"` // e.g. "/" or "/spwpanel"
	CertFile         string `json:"certFile"`
	KeyFile          string `json:"keyFile"`
	SubPath          string `json:"subPath"` // default "/sub/"
	PublicSubBaseURL string `json:"publicSubBaseUrl"`
	SessionTTLHours  int    `json:"sessionTtlHours"`
	ActivityRetainDays int  `json:"activityRetainDays"`
}

func DefaultRoutingConfig() RoutingConfig {
	return RoutingConfig{
		LogLevel:        "warning",
		EnableAccessLog: true,
		EnableDNSLog:    true,
		DNSServers:      []string{"1.1.1.1", "8.8.8.8"},
		BlockAds:        false,
		BlockBitTorrent: true,
		BlockPrivateIPs: true,
		BlockedDomains:  []string{},
		DirectDomains:   []string{},
		Warp: WarpConfig{
			Enabled:       false,
			PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
			Endpoint:      "engage.cloudflareclient.com:2408",
			IPv4:          "172.16.0.2/32",
			Domains:       []string{"geosite:openai", "geosite:netflix"},
		},
	}
}

func DefaultPanelConfig() PanelConfig {
	return PanelConfig{
		ListenIP:           "0.0.0.0",
		ListenPort:         2053,
		BasePath:           "/",
		SubPath:            "/sub/",
		SessionTTLHours:    168,
		ActivityRetainDays: 30,
	}
}
