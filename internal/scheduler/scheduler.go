package scheduler

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"domain-monitor/internal/alert"
	"domain-monitor/internal/config"
	"domain-monitor/internal/db"
	"domain-monitor/internal/logger"
	"domain-monitor/internal/models"
	"domain-monitor/internal/monitor"

	"go.uber.org/zap"
)

// DomainStatus 记录单个域名的监控状态
type DomainStatus struct {
	Domain        string    `json:"domain"`
	LastCheckTime time.Time `json:"last_check_time"`
	IsChecking    bool      `json:"is_checking"`

	// HTTP 状态
	HTTPStatus   int           `json:"http_status"`
	HTTPDuration time.Duration `json:"http_duration"`
	HTTPError    string        `json:"http_error,omitempty"`

	// SSL 状态
	SSLExpiry   time.Time `json:"ssl_expiry,omitempty"`
	SSLDaysLeft int       `json:"ssl_days_left,omitempty"`
	SSLError    string    `json:"ssl_error,omitempty"`

	// WHOIS 状态
	DomainExpiry   time.Time `json:"domain_expiry,omitempty"`
	DomainDaysLeft int       `json:"domain_days_left,omitempty"`
	DomainError    string    `json:"domain_error,omitempty"`
}

// Scheduler 负责定时执行监控任务并处理结果
type Scheduler struct {
	config       *config.Config
	alertService *alert.AlertService
	stopChan     chan struct{}
	wg           sync.WaitGroup
	errorCount   map[string]int // 记录连续失败次数
	mu           sync.Mutex

	domainStatus map[string]*DomainStatus
	statusMu     sync.RWMutex

	configChanged chan struct{}
}

// NewScheduler 创建一个新的调度器实例
func NewScheduler(cfg *config.Config) *Scheduler {
	return &Scheduler{
		config:        cfg,
		alertService:  alert.NewAlertService(&cfg.Alerting),
		stopChan:      make(chan struct{}),
		errorCount:    make(map[string]int),
		domainStatus:  make(map[string]*DomainStatus),
		configChanged: make(chan struct{}, 1),
	}
}

// Start 启动调度器
func (s *Scheduler) Start() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()

		// 启动时立即执行一次
		s.runChecks()

		s.mu.Lock()
		freq := s.config.Alerting.Frequency
		s.mu.Unlock()

		ticker := time.NewTicker(freq)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				s.runChecks()
			case <-s.configChanged:
				ticker.Stop()
				s.mu.Lock()
				freq = s.config.Alerting.Frequency
				s.mu.Unlock()
				ticker = time.NewTicker(freq)
			case <-s.stopChan:
				return
			}
		}
	}()
}

// Stop 停止调度器
func (s *Scheduler) Stop() {
	close(s.stopChan)
	s.wg.Wait()
}

// runChecks 并发执行所有的检查任务
func (s *Scheduler) runChecks() {
	// 从数据库获取活跃域名
	var activeDomains []models.Domain
	if err := db.DB.Where("is_active = ?", true).Find(&activeDomains).Error; err != nil {
		logger.Log.Error("获取域名列表失败", zap.Error(err))
		return
	}

	var wg sync.WaitGroup
	for _, domainModel := range activeDomains {
		wg.Add(1)
		go func(d string, id uint, expectedMatch string) {
			defer wg.Done()
			s.checkDomain(d, id, expectedMatch)
		}(domainModel.Name, domainModel.ID, domainModel.ExpectedMatch)
	}
	wg.Wait()
}

// checkDomain 检查单个域名的 HTTP, SSL 以及过期情况
func (s *Scheduler) checkDomain(domain string, domainID uint, expectedMatch string) {
	targetURL := domain
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "https://" + targetURL
	}

	s.statusMu.Lock()
	if st, ok := s.domainStatus[domain]; ok {
		st.IsChecking = true
	} else {
		s.domainStatus[domain] = &DomainStatus{
			Domain:     domain,
			IsChecking: true,
		}
	}
	s.statusMu.Unlock()

	status := &DomainStatus{
		Domain:        domain,
		LastCheckTime: time.Now(),
		IsChecking:    false,
	}

	s.mu.Lock()
	timeout := s.config.Alerting.Timeout
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var wg sync.WaitGroup
	var mu sync.Mutex

	// 1. HTTP 检查
	wg.Add(1)
	go func() {
		defer wg.Done()
		statusCode, duration, err := monitor.CheckHTTP(ctx, targetURL, expectedMatch)

		mu.Lock()
		status.HTTPStatus = statusCode
		status.HTTPDuration = duration
		if err != nil {
			status.HTTPError = err.Error()
		} else if statusCode >= 400 {
			status.HTTPError = fmt.Sprintf("HTTP 状态异常: %d", statusCode)
		}
		mu.Unlock()

		// 异步保存 HTTP 检查记录
		go func(code int, d time.Duration, e error) {
			errMsg := ""
			if e != nil {
				errMsg = e.Error()
			}
			record := models.CheckRecord{
				DomainID:     domainID,
				CheckType:    "HTTP",
				IsUp:         e == nil && code < 400,
				StatusCode:   code,
				ResponseTime: d,
				ErrorMessage: errMsg,
			}
			db.DB.Create(&record)
		}(statusCode, duration, err)

		if err != nil {
			s.handleError(domain, "HTTP", fmt.Sprintf("HTTP 检查失败: %v", err))
		} else if statusCode >= 400 {
			s.handleError(domain, "HTTP", fmt.Sprintf("HTTP 状态异常: %d", statusCode))
		} else {
			s.handleSuccess(domain, "HTTP", fmt.Sprintf("状态码: %d, 响应时间: %v", statusCode, duration))
		}
	}()

	// 2. SSL 证书检查
	if strings.HasPrefix(targetURL, "https://") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			expiry, err := monitor.CheckSSLCert(ctx, targetURL)

			mu.Lock()
			// 异步保存 SSL 检查记录
			go func(e error, t time.Time) {
				errMsg := ""
				isUp := true
				if e != nil {
					errMsg = e.Error()
					isUp = false
				} else {
					daysLeft := int(time.Until(t).Hours() / 24)
					if daysLeft < 30 {
						isUp = false
						errMsg = fmt.Sprintf("SSL 证书即将过期: 剩余 %d 天", daysLeft)
					}
				}
				record := models.CheckRecord{
					DomainID:     domainID,
					CheckType:    "SSL",
					IsUp:         isUp,
					ErrorMessage: errMsg,
				}
				db.DB.Create(&record)
			}(err, expiry)

			if err != nil {
				status.SSLError = err.Error()
			} else {
				status.SSLExpiry = expiry
				daysLeft := int(time.Until(expiry).Hours() / 24)
				status.SSLDaysLeft = daysLeft
			}
			mu.Unlock()

			if err != nil {
				s.handleError(domain, "SSL", fmt.Sprintf("SSL 证书检查失败: %v", err))
			} else {
				daysLeft := int(time.Until(expiry).Hours() / 24)
				if daysLeft < 30 {
					s.handleError(domain, "SSL", fmt.Sprintf("SSL 证书即将过期: 剩余 %d 天 (过期时间: %v)", daysLeft, expiry.Format("2006-01-02")))
				} else {
					s.handleSuccess(domain, "SSL", fmt.Sprintf("剩余 %d 天有效", daysLeft))
				}
			}
		}()
	}

	// 3. 域名过期时间检查
	wg.Add(1)
	go func() {
		defer wg.Done()
		expiry, err := monitor.CheckDomainExpiry(ctx, domain)

		mu.Lock()
		if err != nil {
			status.DomainError = err.Error()
		} else {
			status.DomainExpiry = expiry
			daysLeft := int(time.Until(expiry).Hours() / 24)
			status.DomainDaysLeft = daysLeft
		}
		mu.Unlock()

		// 异步保存 Domain 检查记录
		go func(e error, t time.Time) {
			errMsg := ""
			isUp := true
			if e != nil {
				errMsg = e.Error()
				isUp = false
			} else {
				daysLeft := int(time.Until(t).Hours() / 24)
				if daysLeft < 30 {
					isUp = false
					errMsg = fmt.Sprintf("域名即将过期: 剩余 %d 天", daysLeft)
				}
			}
			record := models.CheckRecord{
				DomainID:     domainID,
				CheckType:    "WHOIS",
				IsUp:         isUp,
				ErrorMessage: errMsg,
			}
			db.DB.Create(&record)
		}(err, expiry)

		if err != nil {
			logger.Log.Warn("域名 WHOIS 检查失败", zap.String("domain", domain), zap.Error(err))
		} else {
			daysLeft := int(time.Until(expiry).Hours() / 24)
			if daysLeft < 30 {
				s.handleError(domain, "Domain", fmt.Sprintf("域名即将过期: 剩余 %d 天 (过期时间: %v)", daysLeft, strings.Split(expiry.String(), " ")[0]))
			} else {
				s.handleSuccess(domain, "Domain", fmt.Sprintf("剩余 %d 天有效", daysLeft))
			}
		}
	}()

	wg.Wait()

	s.statusMu.Lock()
	s.domainStatus[domain] = status
	s.statusMu.Unlock()
}

func (s *Scheduler) handleError(domain, checkType, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := domain + "_" + checkType
	s.errorCount[key]++
	count := s.errorCount[key]

	logger.Log.Error("检查失败", zap.String("domain", domain), zap.String("type", checkType), zap.String("msg", msg), zap.Int("count", count))

	if count == s.config.Alerting.AlertThreshold {
		s.triggerAlert(domain, checkType, msg)
	}
}

func (s *Scheduler) handleSuccess(domain, checkType, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := domain + "_" + checkType
	if s.errorCount[key] >= s.config.Alerting.AlertThreshold {
		logger.Log.Info("恢复正常", zap.String("domain", domain), zap.String("type", checkType))
		s.triggerRecovery(domain, checkType)
	}
	s.errorCount[key] = 0
}

func (s *Scheduler) triggerAlert(domain, checkType, msg string) {
	s.alertService.SendAlert(domain, checkType, msg)
}

func (s *Scheduler) triggerRecovery(domain, checkType string) {
	s.alertService.SendRecovery(domain, checkType)
}

func (s *Scheduler) GetAllStatus() map[string]DomainStatus {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()

	result := make(map[string]DomainStatus, len(s.domainStatus))
	for k, v := range s.domainStatus {
		if v != nil {
			result[k] = *v
		}
	}
	return result
}

func (s *Scheduler) GetConfig() config.AlertingConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.config.Alerting
}

func (s *Scheduler) AddDomain(domain string, expectedMatch string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return fmt.Errorf("域名不能为空")
	}

	domainModel := models.Domain{Name: domain, ExpectedMatch: expectedMatch, IsActive: true}
	if err := db.DB.Create(&domainModel).Error; err != nil {
		return fmt.Errorf("保存到数据库失败: %v", err)
	}

	s.statusMu.Lock()
	s.domainStatus[domain] = &DomainStatus{
		Domain:     domain,
		IsChecking: true,
	}
	s.statusMu.Unlock()

	go s.checkDomain(domain, domainModel.ID, expectedMatch)

	return nil
}

func (s *Scheduler) RemoveDomain(domain string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return fmt.Errorf("域名不能为空")
	}

	if err := db.DB.Where("name = ?", domain).Delete(&models.Domain{}).Error; err != nil {
		return fmt.Errorf("从数据库删除失败: %v", err)
	}

	s.mu.Lock()
	delete(s.errorCount, domain+"_HTTP")
	delete(s.errorCount, domain+"_SSL")
	delete(s.errorCount, domain+"_Domain")
	s.mu.Unlock()

	s.statusMu.Lock()
	delete(s.domainStatus, domain)
	s.statusMu.Unlock()

	return nil
}

func (s *Scheduler) TriggerCheck(domain string) error {
	var d models.Domain
	if err := db.DB.Where("name = ? AND is_active = ?", domain, true).First(&d).Error; err != nil {
		return fmt.Errorf("域名不存在")
	}

	go s.checkDomain(domain, d.ID, d.ExpectedMatch)

	return nil
}

func (s *Scheduler) UpdateDomain(oldDomain, newDomain string) error {
	oldDomain = strings.TrimSpace(oldDomain)
	newDomain = strings.TrimSpace(newDomain)
	if oldDomain == "" || newDomain == "" {
		return fmt.Errorf("域名不能为空")
	}
	if oldDomain == newDomain {
		return nil
	}

	var d models.Domain
	if err := db.DB.Where("name = ?", oldDomain).First(&d).Error; err != nil {
		return fmt.Errorf("查找旧域名失败")
	}

	if err := db.DB.Model(&d).Update("name", newDomain).Error; err != nil {
		return fmt.Errorf("更新数据库失败: %v", err)
	}

	s.mu.Lock()
	delete(s.errorCount, oldDomain+"_HTTP")
	delete(s.errorCount, oldDomain+"_SSL")
	delete(s.errorCount, oldDomain+"_Domain")
	s.mu.Unlock()

	s.statusMu.Lock()
	delete(s.domainStatus, oldDomain)
	s.domainStatus[newDomain] = &DomainStatus{
		Domain:     newDomain,
		IsChecking: true,
	}
	s.statusMu.Unlock()

	go s.checkDomain(newDomain, d.ID, d.ExpectedMatch)

	return nil
}

func (s *Scheduler) UpdateConfigFull(freq string, threshold int, timeout string, webhookURL string, smtpHost string, smtpPort int, smtpUser string, smtpPass string, alertEmail string) error {
	s.mu.Lock()
	if freq != "" {
		if d, err := time.ParseDuration(freq); err == nil {
			s.config.Alerting.Frequency = d
		}
	}
	if threshold > 0 {
		s.config.Alerting.AlertThreshold = threshold
	}
	if timeout != "" {
		if d, err := time.ParseDuration(timeout); err == nil {
			s.config.Alerting.Timeout = d
		}
	}
	s.config.Alerting.WebhookURL = webhookURL
	s.config.Alerting.SMTPHost = smtpHost
	s.config.Alerting.SMTPPort = smtpPort
	s.config.Alerting.SMTPUser = smtpUser
	s.config.Alerting.SMTPPass = smtpPass
	s.config.Alerting.AlertEmail = alertEmail

	s.mu.Unlock()

	s.Stop()
	time.Sleep(100 * time.Millisecond) // Give it a moment to stop
	s.Start()
	return nil
}
