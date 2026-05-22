package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

var (
	githubWebhookSecret = os.Getenv("GITHUB_WEBHOOK_SECRET")
	telegramBotToken    = os.Getenv("TELEGRAM_BOT_TOKEN")
	telegramChatID      = os.Getenv("TELEGRAM_CHAT_ID")
)

func main() {
	if githubWebhookSecret == "" || telegramBotToken == "" || telegramChatID == "" {
		log.Fatal("missing env: GITHUB_WEBHOOK_SECRET / TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID")
	}

	http.HandleFunc("/webhook/github", githubWebhookHandler)

	addr := ":8080"
	log.Println("listening on", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}

func githubWebhookHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}

	if !verifyGitHubSignature(body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	event := r.Header.Get("X-GitHub-Event")
	if event == "ping" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
		return
	}

	msg, err := buildTelegramMessage(event, body)
	if err != nil {
		log.Printf("skip event %s: %v", event, err)
		w.WriteHeader(http.StatusOK)
		return
	}

	if err := sendTelegramMessage(msg); err != nil {
		log.Printf("send telegram failed: %v", err)
		http.Error(w, "telegram send failed", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func verifyGitHubSignature(body []byte, signature string) bool {
	const prefix = "sha256="

	if !strings.HasPrefix(signature, prefix) {
		return false
	}

	gotHex := strings.TrimPrefix(signature, prefix)

	mac := hmac.New(sha256.New, []byte(githubWebhookSecret))
	mac.Write(body)
	expectedHex := hex.EncodeToString(mac.Sum(nil))

	return hmac.Equal([]byte(gotHex), []byte(expectedHex))
}

func buildTelegramMessage(event string, body []byte) (string, error) {
	switch event {
	case "push":
		var p struct {
			Ref        string `json:"ref"`
			Compare    string `json:"compare"`
			Repository struct {
				FullName string `json:"full_name"`
				HTMLURL  string `json:"html_url"`
			} `json:"repository"`
			Pusher struct {
				Name string `json:"name"`
			} `json:"pusher"`
			HeadCommit *struct {
				Message string `json:"message"`
				URL     string `json:"url"`
			} `json:"head_commit"`
			Commits []struct {
				ID      string `json:"id"`
				Message string `json:"message"`
				URL     string `json:"url"`
			} `json:"commits"`
		}

		if err := json.Unmarshal(body, &p); err != nil {
			return "", err
		}

		branch := strings.TrimPrefix(p.Ref, "refs/heads/")
		commitLines := buildCommitLines(p.Commits)
		if commitLines == "" {
			commitText := "No commit message"
			commitURL := p.Compare

			if p.HeadCommit != nil {
				commitText = firstLine(p.HeadCommit.Message)
				commitURL = p.HeadCommit.URL
			}

			commitLines = fmt.Sprintf("<a href=\"%s\">%s</a>", escAttr(commitURL), esc(commitText))
		}

		return fmt.Sprintf(
			"<b>#Push</b>\n\n"+
				"<b>Repo:</b> <a href=\"%s\">%s</a>\n"+
				"<b>Branch:</b> <code>%s</code>\n"+
				"<b>By:</b> %s\n"+
				"<b>Commits:</b> %d\n"+
				"%s",
			escAttr(p.Repository.HTMLURL),
			esc(p.Repository.FullName),
			esc(branch),
			esc(p.Pusher.Name),
			len(p.Commits),
			commitLines,
		), nil

	case "pull_request":
		var p struct {
			Action     string `json:"action"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
			PullRequest struct {
				Number  int    `json:"number"`
				Title   string `json:"title"`
				HTMLURL string `json:"html_url"`
				User    struct {
					Login string `json:"login"`
				} `json:"user"`
			} `json:"pull_request"`
		}

		if err := json.Unmarshal(body, &p); err != nil {
			return "", err
		}

		return fmt.Sprintf(
			"<b>#PullRequest %s</b>\n\n"+
				"<b>Repo:</b> %s\n"+
				"<b>PR:</b> <a href=\"%s\">#%d %s</a>\n"+
				"<b>By:</b> %s",
			esc(p.Action),
			esc(p.Repository.FullName),
			escAttr(p.PullRequest.HTMLURL),
			p.PullRequest.Number,
			esc(p.PullRequest.Title),
			esc(p.PullRequest.User.Login),
		), nil

	case "issues":
		var p struct {
			Action     string `json:"action"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
			Issue struct {
				Number  int    `json:"number"`
				Title   string `json:"title"`
				HTMLURL string `json:"html_url"`
				User    struct {
					Login string `json:"login"`
				} `json:"user"`
			} `json:"issue"`
		}

		if err := json.Unmarshal(body, &p); err != nil {
			return "", err
		}

		return fmt.Sprintf(
			"<b>#Issue %s</b>\n\n"+
				"<b>Repo:</b> %s\n"+
				"<b>Issue:</b> <a href=\"%s\">#%d %s</a>\n"+
				"<b>By:</b> %s",
			esc(p.Action),
			esc(p.Repository.FullName),
			escAttr(p.Issue.HTMLURL),
			p.Issue.Number,
			esc(p.Issue.Title),
			esc(p.Issue.User.Login),
		), nil

	case "release":
		var p struct {
			Action     string `json:"action"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
			Release struct {
				Name    string `json:"name"`
				TagName string `json:"tag_name"`
				HTMLURL string `json:"html_url"`
				Author  struct {
					Login string `json:"login"`
				} `json:"author"`
			} `json:"release"`
		}

		if err := json.Unmarshal(body, &p); err != nil {
			return "", err
		}

		name := p.Release.Name
		if name == "" {
			name = p.Release.TagName
		}

		return fmt.Sprintf(
			"<b>#Release %s</b>\n\n"+
				"<b>Repo:</b> %s\n"+
				"<b>Release:</b> <a href=\"%s\">%s</a>\n"+
				"<b>Tag:</b> <code>%s</code>\n"+
				"<b>By:</b> %s",
			esc(p.Action),
			esc(p.Repository.FullName),
			escAttr(p.Release.HTMLURL),
			esc(name),
			esc(p.Release.TagName),
			esc(p.Release.Author.Login),
		), nil

	default:
		return "", fmt.Errorf("unsupported event: %s", event)
	}
}

func sendTelegramMessage(text string) error {
	url := fmt.Sprintf(
		"https://api.telegram.org/bot%s/sendMessage",
		telegramBotToken,
	)

	payload := map[string]any{
		"chat_id":                  telegramChatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	resp, err := http.Post(url, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned %d: %s", resp.StatusCode, string(respBody))
	}

	return nil
}

func esc(s string) string {
	return html.EscapeString(s)
}

func escAttr(s string) string {
	return html.EscapeString(s)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func buildCommitLines(commits []struct {
	ID      string `json:"id"`
	Message string `json:"message"`
	URL     string `json:"url"`
}) string {
	if len(commits) == 0 {
		return ""
	}

	lines := make([]string, 0, len(commits))
	for _, commit := range commits {
		shortID := commit.ID
		if len(shortID) > 7 {
			shortID = shortID[:7]
		}

		message := firstLine(commit.Message)
		if message == "" {
			message = "No commit message"
		}

		lines = append(lines, fmt.Sprintf(
			"- <a href=\"%s\"><code>%s</code></a> %s",
			escAttr(commit.URL),
			esc(shortID),
			esc(message),
		))
	}

	return strings.Join(lines, "\n")
}
