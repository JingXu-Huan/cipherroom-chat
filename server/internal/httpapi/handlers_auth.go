package httpapi

import (
	"net/http"

	"chat-server/internal/service"
)

func (s *server) handleAuthChallenge(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := decodeJSON(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	view, err := s.app.Auth.CreateChallenge(r.Context(), clientIP(r))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *server) handleAuthParams(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Auth.GetAuthParams(r.Context(), req.Username, clientIP(r))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleAuthRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username        string `json:"username"`
		DisplayName     string `json:"display_name"`
		AuthSaltB64     string `json:"auth_salt_b64"`
		AuthVerifierB64 string `json:"auth_verifier_b64"`
		ChallengeID     string `json:"challenge_id"`
		CaptchaAnswer   string `json:"captcha_answer"`
		PoWNonce        string `json:"pow_nonce"`
		Website         string `json:"website"`
		InviteCode      string `json:"invite_code"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	user, rawToken, err := s.app.Auth.Register(r.Context(), service.RegisterInput{
		Username:        req.Username,
		DisplayName:     req.DisplayName,
		AuthSaltB64:     req.AuthSaltB64,
		AuthVerifierB64: req.AuthVerifierB64,
		ChallengeID:     req.ChallengeID,
		CaptchaAnswer:   req.CaptchaAnswer,
		PoWNonce:        req.PoWNonce,
		Website:         req.Website,
		InviteCode:      req.InviteCode,
		IP:              clientIP(r),
		UserAgent:       r.UserAgent(),
	})
	if err != nil {
		writeError(w, err)
		return
	}
	setSessionCookie(w, s.app.Cfg, rawToken)
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":          user.ToDTO(),
		"session_token": rawToken,
	})
}

func (s *server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username        string `json:"username"`
		AuthVerifierB64 string `json:"auth_verifier_b64"`
		ChallengeID     string `json:"challenge_id"`
		CaptchaAnswer   string `json:"captcha_answer"`
		PoWNonce        string `json:"pow_nonce"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	user, hasBackup, rawToken, err := s.app.Auth.Login(r.Context(), service.LoginInput{
		Username:        req.Username,
		AuthVerifierB64: req.AuthVerifierB64,
		ChallengeID:     req.ChallengeID,
		CaptchaAnswer:   req.CaptchaAnswer,
		PoWNonce:        req.PoWNonce,
		IP:              clientIP(r),
		UserAgent:       r.UserAgent(),
	})
	if err != nil {
		writeError(w, err)
		return
	}
	setSessionCookie(w, s.app.Cfg, rawToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":           user.ToDTO(),
		"has_key_backup": hasBackup,
		"session_token":  rawToken,
	})
}

func (s *server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := decodeJSON(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	if token := extractSessionToken(r); token != "" {
		_ = s.app.Auth.Logout(r.Context(), token)
	}
	clearSessionCookie(w, s.app.Cfg)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	hasBackup, err := s.app.Auth.GetMe(r.Context(), user)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":           user.ToDTO(),
		"has_key_backup": hasBackup,
	})
}

func (s *server) handleKeysBootstrap(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	var req service.BootstrapKeysInput
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Key.BootstrapKeys(r.Context(), user.ID, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleKeysGetBackup(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	res, err := s.app.Key.GetBackup(r.Context(), user.ID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleKeysUpdateBackup(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	var req service.UpdateBackupInput
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Key.UpdateBackup(r.Context(), user.ID, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleKeysBatchBundles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserIDs []string `json:"user_ids"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	bundles, err := s.app.Key.BatchGetKeyBundles(r.Context(), req.UserIDs)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bundles": bundles,
	})
}
