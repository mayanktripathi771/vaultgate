package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultAPI = "http://localhost:8080"

var httpClient = &http.Client{Timeout: 60 * time.Second}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "login":
		err = cmdLogin(os.Args[2:])
	case "share":
		err = cmdShare(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "list":
		err = cmdList(os.Args[2:])
	case "get":
		err = cmdGet(os.Args[2:])
	case "revoke":
		err = cmdRevoke(os.Args[2:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "vaultgate: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`vaultgate — zero-trust file & secret sharing CLI

Usage:
  vaultgate login  -email <email> [-name <name>] [-api <url>]
  vaultgate share  [-ttl 24h] [-max-downloads 5] [-dlp block|warn] [-password <pw>] <file>
  vaultgate list
  vaultgate status <share-id>
  vaultgate get    [-out <path>] [-password <pw>] <share-id>
  vaultgate revoke <share-id>

Environment:
  VAULTGATE_API    API base URL (default http://localhost:8080)
  VAULTGATE_TOKEN  Bearer JWT override`)
}

func apiBase(override string) string {
	if override != "" {
		return strings.TrimRight(override, "/")
	}
	if env := strings.TrimSpace(os.Getenv("VAULTGATE_API")); env != "" {
		return strings.TrimRight(env, "/")
	}
	return defaultAPI
}

func tokenPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "vaultgate", "token"), nil
}

func saveToken(token string) error {
	p, err := tokenPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(strings.TrimSpace(token)+"\n"), 0o600)
}

func loadToken() (string, error) {
	if env := strings.TrimSpace(os.Getenv("VAULTGATE_TOKEN")); env != "" {
		return env, nil
	}
	p, err := tokenPath()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("not logged in (run `vaultgate login` first)")
	}
	return strings.TrimSpace(string(data)), nil
}

func doJSON(method, url, token string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var errPayload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errPayload) == nil && errPayload.Error != "" {
			return fmt.Errorf("%s (HTTP %d)", errPayload.Error, resp.StatusCode)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		return json.Unmarshal(respBytes, out)
	}
	return nil
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	email := fs.String("email", "", "email address")
	name := fs.String("name", "", "display name")
	api := fs.String("api", "", "VaultGate API base URL")
	_ = fs.Parse(args)

	if strings.TrimSpace(*email) == "" {
		return fmt.Errorf("-email is required")
	}

	var res struct {
		Token string `json:"token"`
		User  struct {
			Email string `json:"email"`
			Sub   string `json:"sub"`
		} `json:"user"`
	}
	err := doJSON(http.MethodPost, apiBase(*api)+"/api/v1/auth/dev-login", "", map[string]string{
		"email": *email,
		"name":  *name,
	}, &res)
	if err != nil {
		return err
	}
	if err := saveToken(res.Token); err != nil {
		return err
	}
	fmt.Printf("Logged in as %s (%s)\n", res.User.Email, res.User.Sub)
	return nil
}

func cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ExitOnError)
	ttlStr := fs.String("ttl", "24h", "expiration duration (e.g. 1h, 24h, 168h)")
	maxDL := fs.Int("max-downloads", 5, "max downloads (0 = unlimited)")
	dlpAction := fs.String("dlp", "block", "DLP enforcement: block or warn")
	password := fs.String("password", "", "optional share passphrase")
	api := fs.String("api", "", "VaultGate API base URL")
	_ = fs.Parse(args)

	if fs.NArg() != 1 {
		return fmt.Errorf("expected exactly 1 file path")
	}
	filePath := fs.Arg(0)
	info, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	ttl, err := time.ParseDuration(*ttlStr)
	if err != nil {
		return fmt.Errorf("invalid -ttl: %w", err)
	}
	token, err := loadToken()
	if err != nil {
		return err
	}

	base := apiBase(*api)
	var created struct {
		Share struct {
			ShareID string `json:"share_id"`
		} `json:"share"`
		UploadURL string `json:"upload_url"`
	}
	err = doJSON(http.MethodPost, base+"/api/v1/shares", token, map[string]any{
		"file_name":     filepath.Base(filePath),
		"content_type":  "application/octet-stream",
		"size_bytes":    info.Size(),
		"ttl_seconds":   int64(ttl.Seconds()),
		"max_downloads": *maxDL,
		"dlp_action":    *dlpAction,
		"password":      *password,
	}, &created)
	if err != nil {
		return err
	}

	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	putReq, err := http.NewRequest(http.MethodPut, created.UploadURL, f)
	if err != nil {
		return err
	}
	putReq.ContentLength = info.Size()
	putReq.Header.Set("Content-Type", "application/octet-stream")
	putResp, err := httpClient.Do(putReq)
	if err != nil {
		return err
	}
	defer putResp.Body.Close()
	if putResp.StatusCode >= 300 {
		return fmt.Errorf("direct S3 upload failed (HTTP %d)", putResp.StatusCode)
	}

	var finalized struct {
		ShareID string `json:"share_id"`
		Status  string `json:"status"`
	}
	err = doJSON(http.MethodPost, base+"/api/v1/shares/"+created.Share.ShareID+"/finalize", token, nil, &finalized)
	if err != nil {
		return err
	}

	fmt.Printf("Share ID : %s\nStatus   : %s\nURL      : http://localhost:5173/s/%s\n", finalized.ShareID, finalized.Status, finalized.ShareID)
	return nil
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	api := fs.String("api", "", "VaultGate API base URL")
	_ = fs.Parse(args)
	token, err := loadToken()
	if err != nil {
		return err
	}
	var res struct {
		Shares []struct {
			ShareID       string `json:"share_id"`
			FileName      string `json:"file_name"`
			Status        string `json:"status"`
			DownloadCount int    `json:"download_count"`
		} `json:"shares"`
	}
	if err := doJSON(http.MethodGet, apiBase(*api)+"/api/v1/shares", token, nil, &res); err != nil {
		return err
	}
	if len(res.Shares) == 0 {
		fmt.Println("No shares found.")
		return nil
	}
	fmt.Printf("%-18s  %-12s  %-10s  %s\n", "SHARE ID", "STATUS", "DOWNLOADS", "FILE")
	for _, s := range res.Shares {
		fmt.Printf("%-18s  %-12s  %-10d  %s\n", s.ShareID, s.Status, s.DownloadCount, s.FileName)
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	api := fs.String("api", "", "VaultGate API base URL")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("expected share-id")
	}
	token, err := loadToken()
	if err != nil {
		return err
	}
	var share map[string]any
	if err := doJSON(http.MethodGet, apiBase(*api)+"/api/v1/shares/"+fs.Arg(0), token, nil, &share); err != nil {
		return err
	}
	pretty, _ := json.MarshalIndent(share, "", "  ")
	fmt.Println(string(pretty))
	return nil
}

func cmdGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	outPath := fs.String("out", "", "output file path (defaults to original filename)")
	password := fs.String("password", "", "share passphrase if protected")
	api := fs.String("api", "", "VaultGate API base URL")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("expected share-id")
	}
	var dl struct {
		DownloadURL string `json:"download_url"`
		FileName    string `json:"file_name"`
	}
	err := doJSON(http.MethodPost, apiBase(*api)+"/api/v1/public/"+fs.Arg(0)+"/download", "", map[string]string{
		"password": *password,
	}, &dl)
	if err != nil {
		return err
	}

	resp, err := httpClient.Get(dl.DownloadURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("download failed (HTTP %d)", resp.StatusCode)
	}

	target := *outPath
	if target == "" {
		target = filepath.Base(dl.FileName)
	}
	outFile, err := os.Create(target)
	if err != nil {
		return err
	}
	defer outFile.Close()
	n, err := io.Copy(outFile, resp.Body)
	if err != nil {
		return err
	}
	fmt.Printf("Saved %s (%d bytes)\n", target, n)
	return nil
}

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	api := fs.String("api", "", "VaultGate API base URL")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("expected share-id")
	}
	token, err := loadToken()
	if err != nil {
		return err
	}
	if err := doJSON(http.MethodDelete, apiBase(*api)+"/api/v1/shares/"+fs.Arg(0), token, nil, nil); err != nil {
		return err
	}
	fmt.Printf("Revoked %s\n", fs.Arg(0))
	return nil
}
