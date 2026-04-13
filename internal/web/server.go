package web

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"domain-monitor/internal/config"
	"domain-monitor/internal/db"
	"domain-monitor/internal/logger"
	"domain-monitor/internal/models"
	"domain-monitor/internal/scheduler"

	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
)

// Server represents the web server
type Server struct {
	addr      string
	scheduler *scheduler.Scheduler
	tmpl      *template.Template
	loginTmpl *template.Template
	config    *config.Config
}

// NewServer creates a new web server instance
func NewServer(addr string, sched *scheduler.Scheduler, cfg *config.Config) *Server {
	// Parse the template file
	tmpl, err := template.ParseFiles("web/templates/index.html")
	if err != nil {
		logger.Log.Fatal("Failed to parse index template", zap.Error(err))
	}
	loginTmpl, err := template.ParseFiles("web/templates/login.html")
	if err != nil {
		logger.Log.Fatal("Failed to parse login template", zap.Error(err))
	}

	return &Server{
		addr:      addr,
		scheduler: sched,
		tmpl:      tmpl,
		loginTmpl: loginTmpl,
		config:    cfg,
	}
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("token")
		if err != nil {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			} else {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
			}
			return
		}

		tokenString := cookie.Value
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			return []byte(s.config.Server.JWTSecret), nil
		})

		if err != nil || !token.Valid {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			} else {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
			}
			return
		}

		next(w, r)
	}
}

// Start starts the HTTP server
func (s *Server) Start() error {
	http.HandleFunc("/login", s.handleLogin)
	http.HandleFunc("/api/login", s.apiLogin)
	http.HandleFunc("/api/logout", s.apiLogout)

	http.HandleFunc("/", s.requireAuth(s.handleIndex))
	http.HandleFunc("/add", s.requireAuth(s.handleAddDomain))
	http.HandleFunc("/delete", s.requireAuth(s.handleDeleteDomain))
	http.HandleFunc("/check", s.requireAuth(s.handleCheckDomain))
	http.HandleFunc("/update", s.requireAuth(s.handleUpdateDomain))
	http.HandleFunc("/settings", s.requireAuth(s.handleSettings))

	// REST APIs
	http.HandleFunc("GET /api/domains", s.requireAuth(s.apiGetDomains))
	http.HandleFunc("POST /api/domains", s.requireAuth(s.apiAddDomain))
	http.HandleFunc("GET /api/domains/{id}", s.requireAuth(s.apiGetDomain))
	http.HandleFunc("PUT /api/domains/{id}", s.requireAuth(s.apiUpdateDomain))
	http.HandleFunc("DELETE /api/domains/{id}", s.requireAuth(s.apiDeleteDomain))
	http.HandleFunc("POST /api/domains/{id}/check", s.requireAuth(s.apiCheckDomain))
	http.HandleFunc("GET /api/domains/{id}/history", s.requireAuth(s.apiGetDomainHistory))

	http.Handle("/metrics", promhttp.Handler())
	logger.Log.Info("Starting web server", zap.String("addr", s.addr))
	return http.ListenAndServe(s.addr, nil)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.loginTmpl.Execute(w, nil)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) apiLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if req.Username == s.config.Server.Username && req.Password == s.config.Server.Password {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"username": req.Username,
			"exp":      time.Now().Add(time.Hour * 24).Unix(),
		})
		tokenString, err := token.SignedString([]byte(s.config.Server.JWTSecret))
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     "token",
			Value:    tokenString,
			Expires:  time.Now().Add(time.Hour * 24),
			HttpOnly: true,
			Path:     "/",
		})

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		return
	}

	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func (s *Server) apiLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    "",
		Expires:  time.Now().Add(-time.Hour),
		HttpOnly: true,
		Path:     "/",
	})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	err := r.ParseForm()
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	domain := r.FormValue("domain")
	if domain != "" {
		if err := s.scheduler.AddDomain(domain, ""); err != nil {
			logger.Log.Error("Failed to add domain", zap.String("domain", domain), zap.Error(err))
		}
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	domain := r.FormValue("domain")
	if domain != "" {
		if err := s.scheduler.RemoveDomain(domain); err != nil {
			logger.Log.Error("Failed to delete domain", zap.String("domain", domain), zap.Error(err))
		}
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleCheckDomain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	domain := r.FormValue("domain")
	if domain != "" {
		if err := s.scheduler.TriggerCheck(domain); err != nil {
			logger.Log.Error("Failed to trigger check for domain", zap.String("domain", domain), zap.Error(err))
		}
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	oldDomain := r.FormValue("old_domain")
	newDomain := r.FormValue("new_domain")

	if oldDomain != "" && newDomain != "" {
		if err := s.scheduler.UpdateDomain(oldDomain, newDomain); err != nil {
			logger.Log.Error("Failed to update domain", zap.String("old", oldDomain), zap.String("new", newDomain), zap.Error(err))
		}
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	freqStr := r.FormValue("frequency")
	thresholdStr := r.FormValue("threshold")
	timeoutStr := r.FormValue("timeout")
	webhookURL := r.FormValue("webhook_url")
	smtpHost := r.FormValue("smtp_host")
	smtpPortStr := r.FormValue("smtp_port")
	smtpUser := r.FormValue("smtp_user")
	smtpPass := r.FormValue("smtp_pass")
	alertEmail := r.FormValue("alert_email")

	threshold, err := strconv.Atoi(thresholdStr)
	if err != nil {
		threshold = 0
	}
	smtpPort, err := strconv.Atoi(smtpPortStr)
	if err != nil {
		smtpPort = 0
	}

	if err := s.scheduler.UpdateConfigFull(freqStr, threshold, timeoutStr, webhookURL, smtpHost, smtpPort, smtpUser, smtpPass, alertEmail); err != nil {
		logger.Log.Error("Failed to update config", zap.Error(err))
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	// Get domain statuses from the scheduler
	statuses := s.scheduler.GetAllStatus()
	monitorConfig := s.scheduler.GetConfig()

	// Prepare data for the template
	data := struct {
		Statuses map[string]scheduler.DomainStatus
		Config   config.AlertingConfig
	}{
		Statuses: statuses,
		Config:   monitorConfig,
	}

	// Execute the template with the data
	err := s.tmpl.Execute(w, data)
	if err != nil {
		logger.Log.Error("Template execution error", zap.Error(err))
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}

type DomainWithStatus struct {
	models.Domain
	Status scheduler.DomainStatus `json:"status"`
}

func (s *Server) apiGetDomains(w http.ResponseWriter, r *http.Request) {
	var domains []models.Domain
	if err := db.DB.Find(&domains).Error; err != nil {
		http.Error(w, "Failed to fetch domains", http.StatusInternalServerError)
		return
	}

	statuses := s.scheduler.GetAllStatus()
	var result []DomainWithStatus
	for _, d := range domains {
		status := statuses[d.Name]
		result = append(result, DomainWithStatus{
			Domain: d,
			Status: status,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (s *Server) apiAddDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain        string `json:"domain"`
		ExpectedMatch string `json:"expected_match"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if req.Domain != "" {
		if err := s.scheduler.AddDomain(req.Domain, req.ExpectedMatch); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) apiUpdateDomain(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain ID", http.StatusBadRequest)
		return
	}

	var domain models.Domain
	if err := db.DB.First(&domain, id).Error; err != nil {
		http.Error(w, "Domain not found", http.StatusNotFound)
		return
	}

	var req struct {
		Domain        string `json:"domain"`
		ExpectedMatch string `json:"expected_match"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if req.Domain != "" && req.Domain != domain.Name {
		if err := s.scheduler.UpdateDomain(domain.Name, req.Domain); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
    if req.ExpectedMatch != domain.ExpectedMatch {
        if err := db.DB.Model(&domain).Update("expected_match", req.ExpectedMatch).Error; err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
    }

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) apiDeleteDomain(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain ID", http.StatusBadRequest)
		return
	}

	var domain models.Domain
	if err := db.DB.First(&domain, id).Error; err != nil {
		http.Error(w, "Domain not found", http.StatusNotFound)
		return
	}

	if err := s.scheduler.RemoveDomain(domain.Name); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) apiCheckDomain(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain ID", http.StatusBadRequest)
		return
	}

	var domain models.Domain
	if err := db.DB.First(&domain, id).Error; err != nil {
		http.Error(w, "Domain not found", http.StatusNotFound)
		return
	}

	if err := s.scheduler.TriggerCheck(domain.Name); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) apiGetDomain(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain ID", http.StatusBadRequest)
		return
	}

	var domain models.Domain
	if err := db.DB.First(&domain, id).Error; err != nil {
		http.Error(w, "Domain not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(domain)
}

func (s *Server) apiGetDomainHistory(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain ID", http.StatusBadRequest)
		return
	}

	var history []models.CheckRecord
	if err := db.DB.Where("domain_id = ?", id).Order("created_at desc").Limit(100).Find(&history).Error; err != nil {
		http.Error(w, "Failed to fetch history", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(history)
}
