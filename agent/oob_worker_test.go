package agent

import (
	"testing"
	"time"
)

// 票据 01：worker per-run OOB Will话装配Test（模型替身，不连真实Service）。

func TestWorkerOOBToolsPerRun(t *testing.T) {
	w := &Worker{}
	if w.oobFactory != nil {
		t.Fatal("Default no OOB factory")
	}
	// SetOOBSessionFactory 装配工厂；每个 run 调一次，返回Will话 + 清理函数。
	calls := 0
	w.SetOOBSessionFactory(func() (oobSession, func(), error) {
		calls++
		fs := &fakeSession{url: "xxxx.oast.pro"}
		return fs, func() {}, nil
	})
	sess, cleanup, err := w.oobFactory()
	if err != nil || sess == nil || cleanup == nil {
		t.Fatalf("Factory must return session and cleanup function: %v", err)
	}
	cleanup()
	if calls != 1 {
		t.Fatalf("Factory should be called once, got %d", calls)
	}
}

func TestWorkerOOBSessionCloseOrder(t *testing.T) {
	// liveSession 关闭次序：先 StopPolling 再 Close（官方客户端契约）。
	var order []string
	ls := &liveSession{it: interactor{client: &fakePollClient{onStop: func() { order = append(order, "stop") }, onClose: func() { order = append(order, "close") }}}}
	if err := ls.Close(); err != nil {
		t.Fatalf("Close Failed: %v", err)
	}
	if len(order) != 2 || order[0] != "stop" || order[1] != "close" {
		t.Fatalf("Shutdown order should be stop→close, got %v", order)
	}
}

func TestOOBPollBoundedWait(t *testing.T) {
	// 有Boundary等待：无回调时 Poll 应在 wait 到期后返回Empty，不永久阻塞。
	ls := &liveSession{it: interactor{client: &fakePollClient{}}}
	start := time.Now()
	its, err := ls.Poll(300 * time.Millisecond)
	if err != nil {
		t.Fatalf("Poll Failed: %v", err)
	}
	if len(its) != 0 {
		t.Fatalf("No callback should return empty: %v", its)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Bounded waits must respect the deadline, took %v", el)
	}
}

// fakePollClient 是 urlClient + StopPolling 的替身。
type fakePollClient struct {
	onStop  func()
	onClose func()
}

func (f *fakePollClient) URL() string { return "u1.xxxx.oast.pro" }
func (f *fakePollClient) StopPolling() error {
	if f.onStop != nil {
		f.onStop()
	}
	return nil
}
func (f *fakePollClient) Close() error {
	if f.onClose != nil {
		f.onClose()
	}
	return nil
}
