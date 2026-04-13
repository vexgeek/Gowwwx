package alert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/smtp"
	"time"

	"domain-monitor/internal/config"
	"domain-monitor/internal/logger"

	"go.uber.org/zap"
)

// AlertService 负责处理告警逻辑
type AlertService struct {
	config *config.AlertingConfig
	client *http.Client
}

// NewAlertService 创建新的告警服务
func NewAlertService(cfg *config.AlertingConfig) *AlertService {
	return &AlertService{
		config: cfg,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

// SendAlert 发送告警
func (s *AlertService) SendAlert(domain, checkType, msg string) {
	// 如果配置了 WebhookURL，则发送 Webhook
	if s.config.WebhookURL != "" {
		s.sendWebhook(domain, checkType, msg)
	}
	// 如果配置了邮件服务器，发送邮件
	if s.config.SMTPHost != "" && s.config.AlertEmail != "" {
		s.sendEmail(domain, checkType, msg, false)
	}
}

// SendRecovery 发送恢复通知
func (s *AlertService) SendRecovery(domain, checkType string) {
	msg := fmt.Sprintf("%s 检查已恢复正常", checkType)
	if s.config.WebhookURL != "" {
		s.sendWebhook(domain, checkType, msg)
	}
	if s.config.SMTPHost != "" && s.config.AlertEmail != "" {
		s.sendEmail(domain, checkType, msg, true)
	}
}

func (s *AlertService) sendEmail(domain, checkType, msg string, isRecovery bool) {
	subject := fmt.Sprintf("🚨 域名监控告警 - %s", domain)
	if isRecovery {
		subject = fmt.Sprintf("✅ 域名监控恢复 - %s", domain)
	}

	body := fmt.Sprintf("域名: %s\r\n类型: %s\r\n信息: %s\r\n", domain, checkType, msg)
	message := []byte(fmt.Sprintf("To: %s\r\nSubject: %s\r\n\r\n%s", s.config.AlertEmail, subject, body))

	auth := smtp.PlainAuth("", s.config.SMTPUser, s.config.SMTPPass, s.config.SMTPHost)
	addr := fmt.Sprintf("%s:%d", s.config.SMTPHost, s.config.SMTPPort)

	go func() {
		err := smtp.SendMail(addr, auth, s.config.SMTPUser, []string{s.config.AlertEmail}, message)
		if err != nil {
			logger.Log.Error("发送邮件失败", zap.Error(err))
		} else {
			logger.Log.Info("发送邮件成功", zap.String("domain", domain))
		}
	}()
}

// sendWebhook 发送 Webhook 请求
func (s *AlertService) sendWebhook(domain, checkType, msg string) {
	payload := map[string]interface{}{
		"msgtype": "text",
		"text": map[string]string{
			"content": fmt.Sprintf("🚨 域名监控告警 🚨\n域名: %s\n类型: %s\n信息: %s", domain, checkType, msg),
		},
	}

	data, err := json.Marshal(payload)
	if err != nil {
		logger.Log.Error("序列化 webhook payload 失败", zap.Error(err))
		return
	}

	req, err := http.NewRequest("POST", s.config.WebhookURL, bytes.NewBuffer(data))
	if err != nil {
		logger.Log.Error("创建 webhook 请求失败", zap.Error(err))
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		logger.Log.Error("发送 webhook 失败", zap.Error(err))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		logger.Log.Error("发送 webhook 失败", zap.Int("status_code", resp.StatusCode))
	} else {
		logger.Log.Info("发送 webhook 成功", zap.String("domain", domain))
	}
}
