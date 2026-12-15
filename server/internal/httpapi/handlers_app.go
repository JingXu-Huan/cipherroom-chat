package httpapi

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func (s *server) handleAppVersion(w http.ResponseWriter, r *http.Request) {
	version := strings.TrimSpace(os.Getenv("CHAT_APP_VERSION"))
	if version == "" {
		version = "1.1.3"
	}
	build := 5
	if rawBuild := strings.TrimSpace(os.Getenv("CHAT_APP_BUILD")); rawBuild != "" {
		if parsed, err := strconv.Atoi(rawBuild); err == nil && parsed > 0 {
			build = parsed
		}
	}
	apkURL := strings.TrimSpace(os.Getenv("CHAT_APP_APK_URL"))
	if apkURL == "" {
		scheme := "https"
		if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "http"
		}
		apkURL = scheme + "://" + r.Host + "/downloads/CipherRoom.apk"
	}
	notes := strings.TrimSpace(os.Getenv("CHAT_APP_RELEASE_NOTES"))
	if notes == "" {
		notes = "修复更新提示横幅偏移、同步 Android 版本号并固定签名支持覆盖安装"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version": version,
		"build":   build,
		"apk_url": apkURL,
		"notes":   notes,
	})
}

func (s *server) handleDownloadAPK(w http.ResponseWriter, r *http.Request) {
	apkPath := strings.TrimSpace(os.Getenv("CHAT_APP_APK_PATH"))
	if apkPath == "" {
		apkPath = filepath.Join("downloads", "CipherRoom.apk")
	}
	info, err := os.Stat(apkPath)
	if err != nil || info.IsDir() {
		writeNotFoundJSON(w)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.android.package-archive")
	w.Header().Set("Content-Disposition", `attachment; filename="CipherRoom.apk"`)
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, apkPath)
}
