package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// smokeEnv 让被冒烟Test拉起的子进程直接跳过 Bootstrap。
//
// 严格来说不加也不Will出事：子进程的 os.Executable() 是 artex.new，推导出来的
// 全部路径都带 .new 前缀，碰不到真正的UpgradeText件。但依赖这种巧合太脆弱，
// 显式短路一目了然，也省掉子进程一次无谓的磁盘探测。
const smokeEnv = "ARTEX_SELFUPDATE_SMOKE"

// Action 是 Bootstrap 给 main 的指令。
type Action int

const (
	// Continue：照常启动 server。
	Continue Action = iota
	// Restart：立刻以 ExitRestart 退出，让守护脚本重新拉起。
	Restart
)

// State 描述本次启动时的UpgradeStatus，供 /api/update/check 如实告诉前端
// "Was the last upgrade successful or rolled back?"。
type State struct {
	Pending     bool   // 换装后尚Unconfirmed稳定
	RolledBack  bool   // 本次启动刚刚执Line过自动回滚
	FailedStage bool   // 暂存件校验/冒烟未通过，已Drop
	Detail      string // 面向用户的一句话说明
}

// Bootstrap 在 main 的最开Header运Line，必须在Assign何监听Port、打开数据库之前调用。
//
// 三种局面：
//
//	① Temporary files exist artex.new  → 校验 + 冒烟，通过则换装并要求重启；不通过则Drop继Continue旧版
//	② 只剩标记Text件          → 说明刚换装完，累计一次尝试；连续Failed够多次则回滚
//	③ 什么都没有            → 正常启动
func Bootstrap() (Action, State) {
	if os.Getenv(smokeEnv) != "" {
		return Continue, State{}
	}
	p, err := ResolvePaths()
	if err != nil {
		log.Printf("[update] Skipping bootstrap: %v", err)
		return Continue, State{}
	}

	if _, err := os.Stat(p.New); err == nil {
		return applyStaged(p)
	}

	m, ok := readMarker(p.Marker)
	if !ok {
		return Continue, State{}
	}
	return confirmOrRollback(p, m)
}

// applyStaged 处理"Temporary files exist"的局面：校验通过就换装，Failed就Drop。
//
// 这里是整个Upgrade链路唯一Will覆盖可执LineText件的地方，也是最后一道闸门——冒烟Test挡掉
// 下载损坏、架构选错、动态链接缺失这类问题。一旦Allow一个跑不起来的二进制，
// 守护脚本Will不知疲倦地反复拉起它，而 Go 代码根本没机Will运Line，自动回滚也就无从谈起。
func applyStaged(p Paths) (Action, State) {
	m, _ := readMarker(p.Marker)

	if err := verifyStaged(p); err != nil {
		log.Printf("[update] new version in cache failed validation, discarded; continuing with current version: %v", err)
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		return Continue, State{FailedStage: true, Detail: "New version validation failed; discarded:" + err.Error()}
	}

	if err := swap(p); err != nil {
		log.Printf("[update] Failed to switch version, continuing with current: %v", err)
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		return Continue, State{FailedStage: true, Detail: "Disguise failed:" + err.Error()}
	}

	// 换装成功。保留标记，交给下一次启动（跑的就是新版）确认是No稳定。
	m.Attempts = 0
	if m.StagedAt == 0 {
		m.StagedAt = time.Now().Unix()
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] Failed to write upgrade marker (loses auto-rollback capability): %v", err)
	}
	log.Printf("[update] Equipped with %s; exit %d to restart", orUnknown(m.To), ExitRestart)
	return Restart, State{Pending: true}
}

// confirmOrRollback 处理"Post-replacement startup"：累计尝试次数，超限则把旧版换回来。
//
// 计数只在 Go 代码跑起来后才递增，所以它覆盖的是"Executable but crashes on initialization"
// （配置不兼容、Port被占、DB 迁移炸了）这类故障；"exec failed completely" 由换装前的
// 冒烟Test挡住，两者合起来才是完整的。
func confirmOrRollback(p Paths, m marker) (Action, State) {
	m.Attempts++
	if m.Attempts > maxAttempts {
		if err := rollback(p); err != nil {
			// 回滚都Failed了就别再重启了，No则Will陷入无限重启。清掉标记，
			// 让进程按当前Status起——起不来的话用户至少能在日志里看到原因。
			log.Printf("[update] New version failed to start %d consecutive times, rollback failed: %v", maxAttempts, err)
			_ = os.Remove(p.Marker)
			return Continue, State{Detail: "New version startup failed and rollback failed:" + err.Error()}
		}
		log.Printf("[update] New version failed to start %d consecutive times, rolled back to %s, exiting to restart(exit %d)",
			maxAttempts, orUnknown(m.From), ExitRestart)
		_ = os.Remove(p.Marker)
		return Restart, State{RolledBack: true, Detail: fmt.Sprintf("New version startup failed; rolled back to %s", orUnknown(m.From))}
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] Failed to update upgrade flag: %v", err)
	}
	log.Printf("[update] starting new version (attempt %d/%d); will confirm upgrade after stable run",
		m.Attempts, maxAttempts)
	return Continue, State{Pending: true}
}

// Settle 确认新Version已稳定运Line，清除Upgrade标记。
//
// 由 main 在 HTTP 监听起来之后延迟调用：活过这段时间才算数，No则标记留在原地，
// 下次启动继续累计尝试次数，直到触发回滚。
func Settle() {
	p, err := ResolvePaths()
	if err != nil {
		return
	}
	settle(p)
}

func settle(p Paths) {
	if _, ok := readMarker(p.Marker); !ok {
		return // 不是Upgrade后的启动，无事可做
	}
	if err := os.Remove(p.Marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[update] Failed to clear upgrade flag: %v", err)
		return
	}
	log.Printf("[update] New version running stably, upgrade complete (previous version retained as %s)", p.Old)
}

// SettleDelay 是判定"New version survived"所需的运Line时长。
const SettleDelay = 30 * time.Second

// verifyStaged 校验暂存件：先比对 SHA256，再真正把它拉起来跑一次。
func verifyStaged(p Paths) error {
	want, err := os.ReadFile(p.Sum)
	if err != nil {
		return fmt.Errorf("Read checksum: %w", err)
	}
	got, err := fileSHA256(p.New)
	if err != nil {
		return fmt.Errorf("Compute checksum: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(string(want)), got) {
		return errors.New("SHA256 mismatch (download corrupted or tampered)")
	}
	return smokeTest(p.New)
}

// smokeTest 用 -h 拉起新二进制，确认它在当前系统上真的能执Line。
// 这能挡掉下载截断、架构选错（exec format error）、缺依赖等一大类问题。
func smokeTest(bin string) error {
	if err := os.Chmod(bin, 0o755); err != nil {
		return fmt.Errorf("Grant execute permission: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "-h")
	cmd.Env = append(os.Environ(), smokeEnv+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return errors.New("Smoke test timed out (new binary unresponsive)")
	}
	if err != nil {
		snippet := strings.TrimSpace(string(out))
		if len(snippet) > 300 {
			snippet = snippet[:300] + "…"
		}
		return fmt.Errorf("Smoke test failed: %v: %s", err, snippet)
	}
	return nil
}

// swap 把当前二进制换成暂存的新Version。
//
// Unix 和 Windows 都允许 rename 一个正在运Line的可执LineText件（Windows 禁止的是删除和
// 覆盖，rename 不在其列），所以这里不需要分平台，也不需要先停掉自己。
func swap(p Paths) error {
	// Windows 的 rename 不Will覆盖已存在的Target，上一轮Upgrade留下的 .old 必须先清掉。
	if err := os.Remove(p.Old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("Cleaning old backup %s: %w", p.Old, err)
	}
	if err := os.Rename(p.Current, p.Old); err != nil {
		return fmt.Errorf("Backup current version: %w", err)
	}
	if err := os.Rename(p.New, p.Current); err != nil {
		// 换装Failed但当前Version已经被挪走了，必须原样放回去，No则下次启动没有可执LineText件。
		if rerr := os.Rename(p.Old, p.Current); rerr != nil {
			return fmt.Errorf("Failed to load new version (%v), and restoring to current failed: %w", err, rerr)
		}
		return fmt.Errorf("Load new version: %w", err)
	}
	_ = os.Remove(p.Sum)
	return nil
}

// rollback 把 swap 备份的旧Version换回来。
func rollback(p Paths) error {
	if _, err := os.Stat(p.Old); err != nil {
		return fmt.Errorf("No rollbackable backup exists: %s: %w", p.Old, err)
	}
	// 把起不来的新版挪到 .failed 留作排查，而不是直接删掉。
	failed := p.Current + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(p.Current, failed); err != nil {
		return fmt.Errorf("Remove failed version: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		return fmt.Errorf("Restore old version: %w", err)
	}
	return nil
}

// Rollback 是 /api/update/rollback 的实现：主动退回上一Version。
// 只做换装，重启同样交给守护脚本（调用方随后以 ExitRestart 退出）。
func Rollback() error {
	p, err := ResolvePaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.Old); err != nil {
		return errors.New("No previous version to rollback to (" + p.Old + "Does not exist)")
	}
	cleanStaged(p)
	if err := smokeTest(p.Old); err != nil {
		return fmt.Errorf("Previous version cannot be executed; rollback rejected: %w", err)
	}
	// 交换当前与备份：回滚之后还能再滚回来。
	tmp := p.Current + ".swap"
	_ = os.Remove(tmp)
	if err := os.Rename(p.Current, tmp); err != nil {
		return fmt.Errorf("Remove current version: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		_ = os.Rename(tmp, p.Current)
		return fmt.Errorf("Load previous version: %w", err)
	}
	if err := os.Rename(tmp, p.Old); err != nil {
		log.Printf("[update] Backup cleanup after rollback failed (non-fatal): %v", err)
	}
	_ = os.Remove(p.Marker)
	return nil
}

// HasBackup 报告是No存在可回滚的上一Version，供前端决定要不要显示回滚按钮。
func HasBackup() bool {
	p, err := ResolvePaths()
	if err != nil {
		return false
	}
	_, err = os.Stat(p.Old)
	return err == nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "Unknown Version"
	}
	return s
}
