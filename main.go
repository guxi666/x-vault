package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/guxi666/x-vault/internal/model"
	"github.com/guxi666/x-vault/internal/security"
	"github.com/guxi666/x-vault/internal/server"
	"github.com/guxi666/x-vault/internal/store"
	"github.com/guxi666/x-vault/internal/xray"
)

func defaultDataDir() string {
	if env := os.Getenv("XVAULT_DATA_DIR"); env != "" {
		return env
	}
	if _, err := os.Stat("/etc/x-vault"); err == nil {
		return "/etc/x-vault"
	}
	return "./data"
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "serve":
		runServe(args)
	case "init":
		runInit(args)
	case "status":
		runStatus(args)
	case "reset-password":
		runResetPassword(args)
	case "set-port":
		runSetPort(args)
	case "set-path":
		runSetPath(args)
	case "set-listen":
		runSetListen(args)
	case "set-tls":
		runSetTLS(args)
	case "disable-2fa":
		runDisable2FA(args)
	case "gen-reality":
		runGenReality()
	case "backup":
		runBackup(args)
	case "version", "-v", "--version":
		fmt.Printf("x-vault v%s\n", server.Version)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`x-vault v%s — 安全、私密的 Xray-core 现代极简管理面板

用法:
  x-vault serve [--data-dir DIR]                      启动面板与 Xray 守护进程
  x-vault init  [--data-dir DIR] [--host IP] [...]    初始化并支持自定义账号/密码/端口/路径/监听地址
  x-vault status [--data-dir DIR]                     查看当前监听地址、端口与路径信息
  x-vault reset-password [USER] [PASS] [--data-dir]   自定义或随机重置管理员账号密码
  x-vault set-port <PORT> [--data-dir DIR]    修改面板端口
  x-vault set-path <PATH> [--data-dir DIR]    修改隐藏根路径（如 /p/mysecret）
  x-vault set-listen <ADDR> [--data-dir DIR]          切换监听地址（127.0.0.1 或 0.0.0.0）
  x-vault set-tls <DOMAIN|off> [--data-dir DIR]       开启自动 ACME HTTPS 证书或关闭 HTTPS
  x-vault disable-2fa [--data-dir DIR]                紧急关闭双因素认证（2FA）
  x-vault gen-reality                         生成一组 X25519 REALITY 密钥对与 ShortID
  x-vault backup [--data-dir DIR]             立即备份配置到 backups/ 目录
  x-vault version                             查看版本号
`, server.Version)
}

func openStore(dataDir string) (*store.Store, store.InitResult) {
	st, res, err := store.Open(filepath.Join(dataDir, "state.json"))
	if err != nil {
		log.Fatalf("打开状态文件失败: %v", err)
	}
	return st, res
}

func runInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	host := fs.String("host", "", "公网 IP 或域名（用于生成订阅链接）")
	xrayBin := fs.String("xray-bin", "", "Xray 可执行文件路径")
	username := fs.String("user", "", "自定义管理员账号")
	password := fs.String("password", "", "自定义管理员密码")
	port := fs.Int("port", 0, "自定义面板端口")
	basePath := fs.String("path", "", "自定义访问路径（如 / 或 /p/secret）")
	listenAddr := fs.String("listen", "", "监听地址（127.0.0.1 或 0.0.0.0）")
	tlsMode := fs.String("tls-mode", "", "HTTPS 模式（off / autocert / custom）")
	tlsDomain := fs.String("tls-domain", "", "自动签发 HTTPS 证书的域名")
	_ = fs.Parse(args)

	st, res := openStore(*dataDir)
	shownPwd := res.PlainPassword

	needUpdate := *host != "" || *xrayBin != "" || *username != "" || *password != "" || *port > 0 || *basePath != "" || *listenAddr != "" || *tlsMode != "" || *tlsDomain != ""
	if needUpdate {
		_, err := st.UpdateSettings(func(c *model.PanelSettings) error {
			if *host != "" {
				c.ServerHost = strings.TrimSpace(*host)
			}
			if *xrayBin != "" {
				c.XrayBinPath = strings.TrimSpace(*xrayBin)
			}
			if *username != "" {
				c.Username = strings.TrimSpace(*username)
			}
			if *password != "" {
				hash, err := security.HashPassword(*password)
				if err != nil {
					return err
				}
				c.PasswordHash = hash
				sec, err := security.RandomHex(32)
				if err != nil {
					return err
				}
				c.SessionSecret = sec
				shownPwd = *password
			}
			if *port > 0 {
				if *port > 65535 {
					return fmt.Errorf("无效端口号: %d", *port)
				}
				c.Port = *port
			}
			if *basePath != "" {
				p := strings.TrimSpace(*basePath)
				if !strings.HasPrefix(p, "/") {
					p = "/" + p
				}
				if len(p) > 1 {
					p = strings.TrimRight(p, "/")
				}
				c.BasePath = p
			}
			if *listenAddr != "" {
				c.ListenAddr = strings.TrimSpace(*listenAddr)
			}
			if *tlsDomain != "" {
				d := strings.TrimSpace(*tlsDomain)
				c.TLSDomain = d
				if c.ServerHost == "" || *host == "" {
					c.ServerHost = d
				}
				if *tlsMode == "" {
					c.TLSMode = "autocert"
				}
			}
			if *tlsMode != "" {
				c.TLSMode = strings.ToLower(strings.TrimSpace(*tlsMode))
			}
			return nil
		})
		if err != nil {
			log.Fatalf("更新初始配置失败: %v", err)
		}
	}
	cfg := st.GetSettings()
	printBootstrapInfo(cfg, shownPwd, res.Created)
}

func printBootstrapInfo(cfg model.PanelSettings, plainPwd string, created bool) {
	scheme := "http"
	if cfg.TLSMode != "off" {
		scheme = "https"
	}
	fmt.Println("============================================================")
	if created {
		fmt.Println("  x-vault 安全初始化完成（请立即妥善保存以下信息）")
	} else {
		fmt.Println("  x-vault 当前面板访问信息")
	}
	fmt.Println("============================================================")
	pathSuffix := cfg.BasePath
	if pathSuffix == "/" {
		pathSuffix = ""
	}
	fmt.Printf("  监听地址   : %s:%d\n", cfg.ListenAddr, cfg.Port)
	fmt.Printf("  访问路径   : %s/\n", pathSuffix)
	fmt.Printf("  管理员账号 : %s\n", cfg.Username)
	if plainPwd != "" {
		fmt.Printf("  管理员密码 : %s\n", plainPwd)
	}
	if cfg.ListenAddr == "127.0.0.1" {
		host := cfg.ServerHost
		if host == "" {
			host = "<你的服务器IP>"
		}
		fmt.Println("------------------------------------------------------------")
		fmt.Println("  [安全模式] 面板仅监听本机 127.0.0.1，公网无法探测。")
		fmt.Printf("  在本机终端执行 SSH 隧道转发：\n")
		fmt.Printf("    ssh -N -L %d:127.0.0.1:%d root@%s\n", cfg.Port, cfg.Port, host)
		fmt.Printf("  然后在本机浏览器打开：\n")
		fmt.Printf("    %s://127.0.0.1:%d%s/\n", scheme, cfg.Port, pathSuffix)
	} else {
		host := cfg.ServerHost
		if cfg.TLSMode == "autocert" && cfg.TLSDomain != "" {
			host = cfg.TLSDomain
		}
		if host == "" {
			host = "<你的服务器IP>"
		}
		fmt.Printf("  HTTPS 模式 : %s\n", cfg.TLSMode)
		fmt.Printf("  访问地址   : %s://%s:%d%s/\n", scheme, host, cfg.Port, pathSuffix)
	}
	fmt.Println("============================================================")
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args)

	st, res := openStore(*dataDir)
	cfg := st.GetSettings()
	if res.Created {
		printBootstrapInfo(cfg, res.PlainPassword, true)
	}

	xm := xray.NewManager()
	if err := xm.Apply(st.GetState()); err != nil {
		log.Printf("[WARN] 启动 Xray 失败（面板仍可正常访问并修复配置）: %v", err)
	}

	srv, err := server.New(st, xm, *dataDir)
	if err != nil {
		log.Fatalf("初始化服务失败: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[x-vault v%s] 面板已启动 -> %s:%d%s/", server.Version, cfg.ListenAddr, cfg.Port, cfg.BasePath)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		xm.Stop()
		log.Fatalf("面板异常退出: %v", err)
	case sig := <-sigCh:
		log.Printf("收到信号 %s，正在优雅关闭...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		xm.Stop()
	}
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args)

	st, _ := openStore(*dataDir)
	printBootstrapInfo(st.GetSettings(), "", false)
}

func runResetPassword(args []string) {
	fs := flag.NewFlagSet("reset-password", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	var positional []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flagArgs = append(flagArgs, args[i])
			if i+1 < len(args) && !strings.Contains(args[i], "=") {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			positional = append(positional, args[i])
		}
	}
	_ = fs.Parse(flagArgs)

	st, _ := openStore(*dataDir)
	var newUser, newPwd string
	switch len(positional) {
	case 0:
		var err error
		newPwd, err = security.RandomPassword(16)
		if err != nil {
			log.Fatal(err)
		}
	case 1:
		newPwd = positional[0]
	default:
		newUser = strings.TrimSpace(positional[0])
		newPwd = positional[1]
	}

	hash, err := security.HashPassword(newPwd)
	if err != nil {
		log.Fatal(err)
	}
	updated, err := st.UpdateSettings(func(c *model.PanelSettings) error {
		if newUser != "" {
			c.Username = newUser
		}
		c.PasswordHash = hash
		sec, err := security.RandomHex(32)
		if err != nil {
			return err
		}
		c.SessionSecret = sec
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("管理员账号已更新为：%s\n管理员密码已更新为：%s\n请执行 systemctl restart x-vault 使改动生效。\n", updated.Username, newPwd)
}

func runSetPort(args []string) {
	if len(args) < 1 {
		log.Fatal("用法: x-vault set-port <PORT> [--data-dir DIR]")
	}
	port, err := strconv.Atoi(args[0])
	if err != nil || port < 1 || port > 65535 {
		log.Fatalf("无效端口号: %s", args[0])
	}
	fs := flag.NewFlagSet("set-port", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args[1:])

	st, _ := openStore(*dataDir)
	_, err = st.UpdateSettings(func(c *model.PanelSettings) error {
		c.Port = port
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("面板端口已更新为 %d，请重启服务生效。\n", port)
}

func runSetPath(args []string) {
	if len(args) < 1 {
		log.Fatal("用法: x-vault set-path <PATH> [--data-dir DIR]")
	}
	p := strings.TrimSpace(args[0])
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	fs := flag.NewFlagSet("set-path", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args[1:])

	st, _ := openStore(*dataDir)
	_, err := st.UpdateSettings(func(c *model.PanelSettings) error {
		c.BasePath = strings.TrimRight(p, "/")
		if c.BasePath == "" {
			c.BasePath = "/"
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("隐藏根路径已更新为 %s，请重启服务生效。\n", p)
}

func runSetListen(args []string) {
	if len(args) < 1 {
		log.Fatal("用法: x-vault set-listen <127.0.0.1|0.0.0.0> [--data-dir DIR]")
	}
	addr := strings.TrimSpace(args[0])
	fs := flag.NewFlagSet("set-listen", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args[1:])

	st, _ := openStore(*dataDir)
	_, err := st.UpdateSettings(func(c *model.PanelSettings) error {
		c.ListenAddr = addr
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("监听地址已更新为 %s，请重启服务生效。\n", addr)
}

func runSetTLS(args []string) {
	if len(args) < 1 {
		log.Fatal("用法: x-vault set-tls <域名|off> [--data-dir DIR]")
	}
	target := strings.TrimSpace(args[0])
	fs := flag.NewFlagSet("set-tls", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args[1:])

	st, _ := openStore(*dataDir)
	_, err := st.UpdateSettings(func(c *model.PanelSettings) error {
		if strings.EqualFold(target, "off") {
			c.TLSMode = "off"
			c.TLSDomain = ""
			return nil
		}
		c.TLSMode = "autocert"
		c.TLSDomain = target
		c.ListenAddr = "0.0.0.0"
		c.ServerHost = target
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	if strings.EqualFold(target, "off") {
		fmt.Println("已关闭面板 HTTPS，请重启服务生效。")
	} else {
		fmt.Printf("已开启自动 ACME HTTPS 证书（域名：%s，监听已切为 0.0.0.0）。\n请确保 Cloudflare 解析使用灰云（仅 DNS）且放行 80 端口，重启服务后访问 https://%s:<端口>/ 即可自动签发。\n", target, target)
	}
}

func runDisable2FA(args []string) {
	fs := flag.NewFlagSet("disable-2fa", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args)

	st, _ := openStore(*dataDir)
	_, err := st.UpdateSettings(func(c *model.PanelSettings) error {
		c.TOTPEnabled = false
		c.TOTPSecret = ""
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("已关闭双因素认证（2FA）。")
}

func runGenReality() {
	priv, pub, err := security.GenerateRealityKeyPair()
	if err != nil {
		log.Fatal(err)
	}
	sid, _ := security.RandomHex(8)
	uuid, _ := security.GenerateUUID()
	fmt.Printf("UUID       : %s\n", uuid)
	fmt.Printf("PrivateKey : %s\n", priv)
	fmt.Printf("PublicKey  : %s\n", pub)
	fmt.Printf("ShortID    : %s\n", sid)
}

func runBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "数据目录")
	_ = fs.Parse(args)

	st, _ := openStore(*dataDir)
	dest, err := st.Backup(filepath.Join(*dataDir, "backups"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("备份已保存至: %s\n", dest)
}
