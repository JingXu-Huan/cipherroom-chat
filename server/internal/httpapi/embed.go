package httpapi

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:webdist
var webDistFS embed.FS

func newSPAHandler() http.Handler {
	sub, err := fs.Sub(webDistFS, "webdist")
	if err != nil {
		return http.NotFoundHandler()
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// API paths must NEVER fall back to index.html.
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			writeNotFoundJSON(w)
			return
		}

		// Ensure index.html exists (may be absent before frontend build).
		indexBytes, err := fs.ReadFile(sub, "index.html")
		if err != nil {
			http.Error(w, "Frontend assets not built yet. Run frontend build into server/internal/httpapi/webdist.", http.StatusNotFound)
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath == "" || cleanPath == "." {
			serveIndexHTML(w, indexBytes)
			return
		}

		// Do not expose placeholder dotfiles such as .gitkeep.
		if strings.HasPrefix(path.Base(cleanPath), ".") {
			serveIndexHTML(w, indexBytes)
			return
		}

		if info, statErr := fs.Stat(sub, cleanPath); statErr == nil && !info.IsDir() {
			if strings.HasPrefix(cleanPath, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			fileServer.ServeHTTP(w, r)
			return
		}

		// SPA history-API fallback for client-side routes (e.g. /chat, /admin).
		serveIndexHTML(w, indexBytes)
	})
}

func serveIndexHTML(w http.ResponseWriter, content []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}
