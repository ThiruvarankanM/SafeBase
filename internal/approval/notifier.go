package approval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type Notifier struct {
	slackWebhook string
	slackEnabled bool
	dashboardURL string
	httpClient   *http.Client
}

func NewNotifier(slackWebhook string, slackEnabled bool, dashboardURL string) *Notifier {
	return &Notifier{
		slackWebhook: slackWebhook,
		slackEnabled: slackEnabled,
		dashboardURL: dashboardURL,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

type slackPayload struct {
	Text        string            `json:"text"`
	Attachments []slackAttachment `json:"attachments"`
}

type slackAttachment struct {
	Color   string        `json:"color"`
	Fields  []slackField  `json:"fields"`
	Actions []slackAction `json:"actions,omitempty"`
	Footer  string        `json:"footer"`
	Ts      int64         `json:"ts"`
}

type slackField struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

type slackAction struct {
	Type  string `json:"type"`
	Text  string `json:"text"`
	URL   string `json:"url"`
	Style string `json:"style"`
}

func (n *Notifier) NotifyPending(req *Request) error {
	if !n.slackEnabled || n.slackWebhook == "" {
		return nil
	}

	color := "#FFA500" // orange for medium
	if req.Risk == "CRITICAL" {
		color = "#FF0000" // red for critical
	}

	agentLabel := ""
	if req.IsAIAgent {
		agentLabel = " (AI Agent)"
	}

	approveURL := fmt.Sprintf("%s/approve/%s", n.dashboardURL, req.ID)
	cancelURL := fmt.Sprintf("%s/cancel/%s", n.dashboardURL, req.ID)

	payload := slackPayload{
		Text: fmt.Sprintf(":warning: *SafeBase Alert — %s RISK*", req.Risk),
		Attachments: []slackAttachment{
			{
				Color: color,
				Fields: []slackField{
					{Title: "Query", Value: fmt.Sprintf("```%s```", req.SQL), Short: false},
					{Title: "Tables", Value: fmt.Sprintf("%v", req.Tables), Short: true},
					{Title: "Environment", Value: req.Environment, Short: true},
					{Title: "Initiated by", Value: req.Username + agentLabel, Short: true},
					{Title: "Database", Value: req.Database, Short: true},
					{Title: "Reason", Value: req.Reason, Short: false},
					{Title: "Expires", Value: req.ExpiresAt.Format(time.RFC3339), Short: true},
				},
				Actions: []slackAction{
					{Type: "button", Text: "✅ APPROVE", URL: approveURL, Style: "primary"},
					{Type: "button", Text: "❌ CANCEL", URL: cancelURL, Style: "danger"},
				},
				Footer: "SafeBase Proxy",
				Ts:     req.CreatedAt.Unix(),
			},
		},
	}

	return n.send(payload)
}

func (n *Notifier) NotifyBlocked(req *Request) error {
	if !n.slackEnabled || n.slackWebhook == "" {
		return nil
	}

	agentLabel := ""
	if req.IsAIAgent {
		agentLabel = " (AI Agent)"
	}

	approveURL := fmt.Sprintf("%s/approve/%s", n.dashboardURL, req.ID)

	payload := slackPayload{
		Text: ":no_entry: *SafeBase — CRITICAL QUERY BLOCKED*",
		Attachments: []slackAttachment{
			{
				Color: "#FF0000",
				Fields: []slackField{
					{Title: "Query", Value: fmt.Sprintf("```%s```", req.SQL), Short: false},
					{Title: "Tables", Value: fmt.Sprintf("%v", req.Tables), Short: true},
					{Title: "Environment", Value: req.Environment, Short: true},
					{Title: "Initiated by", Value: req.Username + agentLabel, Short: true},
					{Title: "Reason", Value: req.Reason, Short: false},
				},
				Actions: []slackAction{
					{Type: "button", Text: "✅ APPROVE ANYWAY (DBA only)", URL: approveURL, Style: "danger"},
				},
				Footer: "SafeBase Proxy",
				Ts:     req.CreatedAt.Unix(),
			},
		},
	}

	return n.send(payload)
}

func (n *Notifier) send(payload slackPayload) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal slack payload: %w", err)
	}

	resp, err := n.httpClient.Post(n.slackWebhook, "application/json", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("send slack notification: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack returned status %d", resp.StatusCode)
	}
	return nil
}
