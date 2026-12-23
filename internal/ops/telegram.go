package ops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SPW-SL/SPW-XUI/internal/store"
)

type TelegramService struct {
	st *store.Store
}

func NewTelegramService(st *store.Store) *TelegramService {
	return &TelegramService{st: st}
}

func (t *TelegramService) SendAdminMessage(htmlText string) error {
	cfg := t.st.GetTelegramConfig()
	if !cfg.Enabled || cfg.BotToken == "" || cfg.AdminChatID == "" {
		return nil
	}
	return SendTelegramMessage(cfg.BotToken, cfg.AdminChatID, htmlText)
}

func (t *TelegramService) NotifyDepletedClients(emails []string) {
	cfg := t.st.GetTelegramConfig()
	if !cfg.Enabled || !cfg.NotifyQuotaExpiry || cfg.BotToken == "" || len(emails) == 0 {
		return
	}
	msg := fmt.Sprintf("<b>SPW X-UI Quota / Expiry Alert</b>\nDisabled %d client(s): <code>%s</code>",
		len(emails), strings.Join(emails, ", "))
	_ = SendTelegramMessage(cfg.BotToken, cfg.AdminChatID, msg)
}

// SendBackup creates a consistent SQLite snapshot via VACUUM INTO and uploads it to Telegram AdminChatID.
func (t *TelegramService) SendBackup(caption string) error {
	cfg := t.st.GetTelegramConfig()
	if cfg.BotToken == "" || cfg.AdminChatID == "" {
		return fmt.Errorf("telegram bot token and admin chat ID are required")
	}

	tmpBackup := filepath.Join(os.TempDir(), fmt.Sprintf("spw-ui-backup-%s.db", time.Now().UTC().Format("20060102-150405")))
	defer os.Remove(tmpBackup)

	escapedPath := strings.ReplaceAll(tmpBackup, "'", "''")
	if _, err := t.st.RawDB().Exec(fmt.Sprintf("VACUUM INTO '%s'", escapedPath)); err != nil {
		return err
	}

	return SendTelegramDocument(cfg.BotToken, cfg.AdminChatID, tmpBackup, caption)
}

func SendTelegramMessage(botToken, chatID, htmlText string) error {
	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", strings.TrimSpace(botToken))
	payload, _ := json.Marshal(map[string]any{
		"chat_id":    strings.TrimSpace(chatID),
		"text":       htmlText,
		"parse_mode": "HTML",
	})
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Post(apiURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("telegram API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

func SendTelegramDocument(botToken, chatID, filePath, caption string) error {
	fh, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer fh.Close()

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("chat_id", strings.TrimSpace(chatID))
	if caption != "" {
		_ = writer.WriteField("caption", caption)
	}
	part, err := writer.CreateFormFile("document", filepath.Base(filePath))
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, fh); err != nil {
		return err
	}
	writer.Close()

	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendDocument", strings.TrimSpace(botToken))
	req, err := http.NewRequest("POST", apiURL, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("telegram sendDocument HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}
