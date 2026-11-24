package server

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

// The file manager owns only data/workspace. Internal stores and task archives
// live outside it. os.Root enforces this boundary during each filesystem syscall,
// including when a path is concurrently replaced with a symlink or junction.
const (
	maxWorkspaceRead   = 2 << 20
	maxWorkspaceUpload = 512 << 20
)

func (s *Server) wsRoot() (*os.Root, error) {
	base, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	if err := base.MkdirAll("workspace", 0o755); err != nil {
		return nil, err
	}
	info, err := base.Lstat("workspace")
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("workspace must not be a link")
	}
	return base.OpenRoot("workspace")
}

func (s *Server) wsResolve(rel string) (string, bool) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return ".", true
	}
	// Reject Windows drive names, alternate data streams and both path separators
	// on every platform, so an uploaded path has the same meaning everywhere.
	if strings.Contains(rel, ":") || strings.Contains(rel, "\\") || !filepath.IsLocal(rel) {
		return "", false
	}
	return filepath.Clean(rel), true
}

func (s *Server) wsRel(path string) string {
	if path == "." {
		return ""
	}
	return filepath.ToSlash(path)
}

// Replace the directory entry atomically instead of truncating an existing file.
// A hard link planted by a local process therefore cannot overwrite its target.
func wsReplace(root *os.Root, name string, src io.Reader) error {
	parent := filepath.Dir(name)
	f, err := root.OpenFile(filepath.Join(parent, ".upload-"+uuid.NewString()), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	temp := filepath.Join(parent, filepath.Base(f.Name()))
	defer root.Remove(temp)
	_, err = io.Copy(f, src)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return root.Rename(temp, name)
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	root, err := s.wsRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "Invalid path.")
		return
	}
	fi, err := root.Stat(abs)
	if err != nil {
		writeErr(w, 404, "Path missing")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "Not a directory.")
		return
	}
	directory, err := root.Open(abs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer directory.Close()
	ents, err := directory.ReadDir(-1)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  s.wsRel(filepath.Join(abs, e.Name())),
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// 目录在前，各自按Name排序。
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	root, err := s.wsRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "Invalid path.")
		return
	}
	fi, err := root.Stat(abs)
	if err != nil {
		writeErr(w, 404, "File missing")
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "Is a directory, cannot read as file")
		return
	}
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := root.ReadFile(abs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	root, err := s.wsRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == "." {
		writeErr(w, 400, "Invalid path.")
		return
	}
	if fi, err := root.Stat(abs); err == nil && fi.IsDir() {
		writeErr(w, 400, "Target")
		return
	}
	if err := root.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := wsReplace(root, abs, strings.NewReader(req.Content)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	root, err := s.wsRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == "." {
		writeErr(w, 400, "Invalid path.")
		return
	}
	if err := root.MkdirAll(abs, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	root, err := s.wsRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "Invalid path.")
		return
	}
	if abs == "." {
		writeErr(w, 400, "Cannot delete workspace")
		return
	}
	if _, err := root.Stat(abs); err != nil {
		writeErr(w, 404, "Path missing")
		return
	}
	if err := root.RemoveAll(abs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	root, err := s.wsRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "Invalid path.")
		return
	}
	fi, err := root.Stat(abs)
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "File missing")
		return
	}
	name := filepath.Base(abs)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	f, err := root.Open(abs)
	if err != nil {
		writeErr(w, 404, "File missing")
		return
	}
	defer f.Close()
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	root, err := s.wsRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	dirAbs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "Invalid path.")
		return
	}
	if fi, err := root.Stat(dirAbs); err != nil || !fi.IsDir() {
		writeErr(w, 400, "Target directory does not exist")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "Upload parsing failed or exceeded size limit:"+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "Missing uploaded file (form field 'file')")
		return
	}
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destAbs, okd := s.wsResolve(filepath.ToSlash(filepath.Join(s.wsRel(dirAbs), name)))
		if !okd {
			continue
		}
		if err := saveWorkspaceUpload(root, hdr, destAbs); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveWorkspaceUpload(root *os.Root, hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	return wsReplace(root, dest, src)
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}

// Check SQLite's resolved main file rather than interpreting configurable DSNs.
func validateWorkspaceDatabase(pg *pgdb.DB, dir string) error {
	var seq int
	var name, path string
	if err := pg.QueryRow("PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
		return err
	}
	if path == "" {
		return nil
	}
	dbPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	workspace := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		return err
	}
	info, err := os.Lstat(workspace)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("workspace must not be a link")
	}
	canonical, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(canonical, dbPath)
	if err == nil && (rel == "." || filepath.IsLocal(rel)) {
		return fmt.Errorf("ARTEX_DB_PATH must be outside the managed workspace")
	}
	return nil
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	root, err := os.OpenRoot(filepath.Dir(dest))
	if err != nil {
		return err
	}
	defer root.Close()
	return saveWorkspaceUpload(root, hdr, filepath.Base(dest))
}
