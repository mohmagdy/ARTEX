package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 总览「Target管理」的人工 CRUD Interface。与 agent 侧的 set_goals 工具Write同一批 goal 节点,
// 但入口是人类在 UI 上直接增删改;新增/修改后复用「复活Assign务」逻辑(admitTask resume:
// 终态→running、解除暂停、必要时排队),删除不复活(按产品决策)。每个变更 handler 都走
// beginTaskOperation/decInflight,避免与Assign务删除竞态(与Intent CRUD 一致)。

// listGoals 返回本Assign务的全部Target(text/vulnclass/state 拆好),供Target管理卡片渲染。
func (s *Server) listGoals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"goals": goalDTOs(goals)})
}

// addGoal 人工新增一个Target:落库(挂到Assign务根 spawns 下)→ 记一条「新增了Target」触发唤醒
// planner → 复活Assign务,让Planner据新Target重判是No达成。
func (s *Server) addGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot add target")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		Text           string   `json:"text"`
		VulnClass      string   `json:"vulnclass"`
		CoverageMinPct *float64 `json:"coverage_min_pct"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "Target content cannot be empty")
		return
	}
	payload := map[string]any{"text": text}
	if body.CoverageMinPct != nil {
		if *body.CoverageMinPct < 0 || *body.CoverageMinPct > 100 {
			writeErr(w, 400, "coverage_min_pct must be 0–100")
			return
		}
		payload["coverage_min_pct"] = *body.CoverageMinPct
	}
	if vc := strings.TrimSpace(body.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	id, err := t.Store.AddGoal(payload, "human")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if of, _ := t.Store.OriginFactID(); of > 0 && id > 0 {
		_ = t.Store.Link(of, db.RelSpawns, id) // goal descends from the task root (origin fact)
	}
	t.NotifyGoal([]string{text}) // 记「人新增了Target:…」触发并唤醒 planner
	s.reviveTask(t)              // 把已完成/暂停的Assign务拉回运Line态继Continue
	node, _ := t.Store.GetNode(id)
	if node == nil {
		writeErr(w, 500, "Failed to read after goal write")
		return
	}
	writeJSON(w, 200, goalDTO(node))
}

// editGoal 人工修改一个TargetText本(及 vulnclass):改库 → 记「用户修改了Target由 old 变为 new」
// 触发唤醒 planner → 复活Assign务,让Planner据新Target调整方向。
func (s *Server) editGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot modify target")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	var body struct {
		Text      string          `json:"text"`
		VulnClass string          `json:"vulnclass"`
		Coverage  json.RawMessage `json:"coverage_min_pct"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "Target content cannot be empty")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "Target not found")
		return
	}
	oldText := goalDTO(node).Text
	var coverage []*float64
	if len(body.Coverage) > 0 {
		var value *float64
		if json.Unmarshal(body.Coverage, &value) != nil || (value != nil && (*value < 0 || *value > 100)) {
			writeErr(w, 400, "coverage_min_pct must be null or 0–100")
			return
		}
		coverage = append(coverage, value)
	}
	if err := t.Store.UpdateGoalPayload(gid, text, strings.TrimSpace(body.VulnClass), coverage...); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalEdited(oldText, text) // 记「人修改了Target由 old 变为 new」触发并唤醒 planner
	s.reviveTask(t)                   // 与新增一致:复活Assign务据新Target重判
	updated, _ := t.Store.GetNode(gid)
	if updated == nil {
		writeErr(w, 500, "Failed to read after goal update")
		return
	}
	writeJSON(w, 200, goalDTO(updated))
}

// deleteGoal 人工删除一个Target(硬删除,级联删边/锚点):删库 → 记「用户删除了该Target X」
// 触发唤醒 planner 据此重判剩余Target。按产品决策,删除【不】复活Assign务。
func (s *Server) deleteGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot delete target")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "Target not found")
		return
	}
	text := goalDTO(node).Text
	if err := t.Store.DeleteGoal(gid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalDeleted(text) // 记「人删除了该Target:…」触发并唤醒 planner(不复活Assign务)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
