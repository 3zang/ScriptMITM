package rules

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadJDLoonTemplate(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "web", "dist", "templates", "jd-loon.js"))
	if err != nil {
		t.Fatalf("read JD Loon template: %v", err)
	}
	return string(data)
}

func jdLoonRule(script string) Rule {
	return Rule{
		ID:        "jd-loon-test",
		Name:      "JD Loon template",
		Enabled:   true,
		Priority:  100,
		TimeoutMs: 1000,
		Match: Match{
			HostRegex: `^(api\.m\.jd\.com|[A-Za-z0-9_]{32}\.jddebug\.com)$`,
			PathRegex: `^/(client\.action|diagnose)$`,
		},
		Script: script,
	}
}

func jdAPIRequest(functionID string) *RequestInput {
	query := "functionId=" + functionID
	return &RequestInput{
		ClientIP: "192.168.0.47",
		Scheme:   "https",
		Method:   "GET",
		Host:     "api.m.jd.com",
		Port:     443,
		Path:     "/client.action",
		Query:    query,
		URL:      "https://api.m.jd.com/client.action?" + query,
	}
}

func jdJSONResponse(body string) *ResponseInput {
	return &ResponseInput{
		Status:  200,
		Headers: map[string][]string{"Content-Type": {"application/json"}},
		Body:    []byte(body),
	}
}

func decodeJDLoonJSON(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode response JSON: %v\nbody=%s", err, body)
	}
	return out
}

func TestJDLoonTemplateDebugReject(t *testing.T) {
	engine := NewEngine(nil, 300*time.Millisecond, 5*time.Second)
	rule := jdLoonRule(loadJDLoonTemplate(t))
	host := strings.Repeat("a", 32) + ".jddebug.com"

	req := &RequestInput{
		ClientIP: "192.168.0.47", Scheme: "http", Method: "GET", Host: host,
		Port: 80, Path: "/diagnose", Query: "id=1", URL: "http://" + host + "/diagnose?id=1",
	}
	res := engine.TestRule(context.Background(), rule, "request", req, nil)
	if !res.Matched || res.Action != ActionRespond || res.Status != 403 {
		t.Fatalf("debug diagnose request was not rejected: %+v", res)
	}
	if res.Error != "" {
		t.Fatalf("unexpected script error: %s", res.Error)
	}

	req.Scheme = "https"
	req.Port = 443
	req.URL = "https://" + host + "/diagnose?id=1"
	res = engine.TestRule(context.Background(), rule, "request", req, nil)
	if !res.Matched || res.Action != ActionContinue {
		t.Fatalf("HTTPS diagnose request should continue, got: %+v", res)
	}
}

func TestJDLoonTemplateMapLocal(t *testing.T) {
	engine := NewEngine(nil, 300*time.Millisecond, 5*time.Second)
	rule := jdLoonRule(loadJDLoonTemplate(t))

	for _, functionID := range []string{
		"searchBoxWord", "stationPullService", "uniformRecommend0", "uniformRecommend6",
	} {
		t.Run(functionID, func(t *testing.T) {
			res := engine.TestRule(context.Background(), rule, "request", jdAPIRequest(functionID), nil)
			if !res.Matched || res.Action != ActionRespond || res.Status != 200 {
				t.Fatalf("Map Local did not respond: %+v", res)
			}
			if string(res.ResponseBody) != "{}" {
				t.Fatalf("unexpected Map Local body: %q", res.ResponseBody)
			}
			if got := res.ResponseHeaders.Get("Content-Type"); got != "application/json" {
				t.Fatalf("unexpected Content-Type: %q", got)
			}
			if res.Error != "" {
				t.Fatalf("unexpected script error: %s", res.Error)
			}
		})
	}

	other := engine.TestRule(context.Background(), rule, "request", jdAPIRequest("notMapped"), nil)
	if other.Action != ActionContinue {
		t.Fatalf("unmapped functionId should continue: %+v", other)
	}
}

func TestJDLoonTemplateBasicConfigRewrite(t *testing.T) {
	engine := NewEngine(nil, 300*time.Millisecond, 5*time.Second)
	rule := jdLoonRule(loadJDLoonTemplate(t))
	req := jdAPIRequest("basicConfig")

	t.Run("rewrites existing fields only", func(t *testing.T) {
		resp := jdJSONResponse(`{"data":{"JDMessage":{"socketmonitor":{"isSocketEstablishedAhead":1,"isSocketReport":1,"keep":7}},"JDHttpToolKit":{"httpdns":{"httpdns":1,"keep":9}},"other":true},"code":0}`)
		res := engine.TestRule(context.Background(), rule, "response", req, resp)
		if res.Error != "" || res.Action != ActionContinue {
			t.Fatalf("basicConfig script failed: %+v", res)
		}
		body := decodeJDLoonJSON(t, res.ResponseBody)
		data := body["data"].(map[string]any)
		monitor := data["JDMessage"].(map[string]any)["socketmonitor"].(map[string]any)
		if monitor["isSocketEstablishedAhead"] != float64(0) || monitor["isSocketReport"] != float64(0) {
			t.Fatalf("socketmonitor fields were not rewritten: %#v", monitor)
		}
		if monitor["keep"] != float64(7) {
			t.Fatalf("unrelated socketmonitor field changed: %#v", monitor)
		}
		httpdns := data["JDHttpToolKit"].(map[string]any)["httpdns"].(map[string]any)
		if httpdns["httpdns"] != float64(0) || httpdns["keep"] != float64(9) {
			t.Fatalf("httpdns fields were not rewritten correctly: %#v", httpdns)
		}
	})

	t.Run("does not add missing fields", func(t *testing.T) {
		resp := jdJSONResponse(`{"data":{"JDMessage":{"socketmonitor":{"isSocketEstablishedAhead":1}}}}`)
		res := engine.TestRule(context.Background(), rule, "response", req, resp)
		body := decodeJDLoonJSON(t, res.ResponseBody)
		monitor := body["data"].(map[string]any)["JDMessage"].(map[string]any)["socketmonitor"].(map[string]any)
		if _, ok := monitor["isSocketReport"]; ok {
			t.Fatalf("missing isSocketReport was unexpectedly added: %#v", monitor)
		}
		if monitor["isSocketEstablishedAhead"] != float64(0) {
			t.Fatalf("existing field was not rewritten: %#v", monitor)
		}
	})

	t.Run("invalid JSON is left untouched", func(t *testing.T) {
		original := `not-json`
		res := engine.TestRule(context.Background(), rule, "response", req, jdJSONResponse(original))
		if res.Error != "" || res.Action != ActionContinue {
			t.Fatalf("invalid JSON should not fail the request: %+v", res)
		}
		if string(res.ResponseBody) != original {
			t.Fatalf("invalid JSON body changed: %q", res.ResponseBody)
		}
	})
}

func TestJDLoonTemplateRemoveAds(t *testing.T) {
	engine := NewEngine(nil, 300*time.Millisecond, 5*time.Second)
	rule := jdLoonRule(loadJDLoonTemplate(t))

	t.Run("deliverLayer", func(t *testing.T) {
		resp := jdJSONResponse(`{"bannerInfo":{"x":1},"floors":[{"mId":"banner"},{"mId":"keep"},{"mId":"jdDeliveryBanner"}],"other":1}`)
		res := engine.TestRule(context.Background(), rule, "response", jdAPIRequest("deliverLayer"), resp)
		body := decodeJDLoonJSON(t, res.ResponseBody)
		if _, ok := body["bannerInfo"]; ok {
			t.Fatalf("bannerInfo was not removed: %#v", body)
		}
		floors := body["floors"].([]any)
		if len(floors) != 1 || floors[0].(map[string]any)["mId"] != "keep" {
			t.Fatalf("unexpected floors after filtering: %#v", floors)
		}
		if body["other"] != float64(1) {
			t.Fatalf("unrelated field changed: %#v", body)
		}
	})

	t.Run("getTabHomeInfo", func(t *testing.T) {
		resp := jdJSONResponse(`{"result":{"iconInfo":{"x":1},"roofTop":{"y":2},"keep":3}}`)
		res := engine.TestRule(context.Background(), rule, "response", jdAPIRequest("getTabHomeInfo"), resp)
		body := decodeJDLoonJSON(t, res.ResponseBody)
		result := body["result"].(map[string]any)
		if _, ok := result["iconInfo"]; ok {
			t.Fatalf("iconInfo was not removed: %#v", result)
		}
		if _, ok := result["roofTop"]; ok {
			t.Fatalf("roofTop was not removed: %#v", result)
		}
		if result["keep"] != float64(3) {
			t.Fatalf("unrelated result field changed: %#v", result)
		}
	})

	t.Run("myOrderInfo", func(t *testing.T) {
		resp := jdJSONResponse(`{"floors":[{"mId":"bannerFloor"},{"mId":"bpDynamicFloor"},{"mId":"plusFloor"},{"mId":"virtualServiceCenter","data":{"virtualServiceCenters":[{"serviceList":[{"serviceTitle":"精选特惠"},{"serviceTitle":"keep"}]}]}},{"mId":"customerServiceFloor","data":{"moreText":"more","moreIcon":"x","moreIcon_dark":"y"}},{"mId":"keep"}]}`)
		res := engine.TestRule(context.Background(), rule, "response", jdAPIRequest("myOrderInfo"), resp)
		body := decodeJDLoonJSON(t, res.ResponseBody)
		floors := body["floors"].([]any)
		if len(floors) != 3 {
			t.Fatalf("unexpected order floor count: %#v", floors)
		}
		virtual := floors[0].(map[string]any)["data"].(map[string]any)["virtualServiceCenters"].([]any)[0].(map[string]any)["serviceList"].([]any)
		if len(virtual) != 1 || virtual[0].(map[string]any)["serviceTitle"] != "keep" {
			t.Fatalf("unexpected virtual service cards: %#v", virtual)
		}
		customer := floors[1].(map[string]any)["data"].(map[string]any)
		if customer["moreText"] != " " {
			t.Fatalf("customerServiceFloor moreText was not blanked: %#v", customer)
		}
		if _, ok := customer["moreIcon"]; ok {
			t.Fatalf("customerServiceFloor moreIcon was not removed: %#v", customer)
		}
		if _, ok := customer["moreIcon_dark"]; ok {
			t.Fatalf("customerServiceFloor moreIcon_dark was not removed: %#v", customer)
		}
	})

	t.Run("personinfoBusiness", func(t *testing.T) {
		resp := jdJSONResponse(`{"floors":[{"mId":"buyOften"},{"mId":"basefloorinfo","data":{"commonPopup":{"x":1},"commonPopup_dynamic":{"x":2},"commonTips":[1],"commonWindows":[2],"floatLayer":{"x":3}}},{"mId":"iconToolFloor","data":{"nodes":[[{"functionId":"huanletaojin"},{"functionId":"not-listed"},{"functionId":"applezhushou"}],[{"functionId":"wenyisheng"},{"functionId":"unknown"}]]}},{"mId":"orderIdFloor","data":{"commentRemindInfo":{"infos":[{"x":1}]}}},{"mId":"userinfo","data":{"newPlusBlackCard":{"x":1},"bgImgInfo":{"bgImg":"keep"}}},{"mId":"keep"}]}`)
		res := engine.TestRule(context.Background(), rule, "response", jdAPIRequest("personinfoBusiness"), resp)
		body := decodeJDLoonJSON(t, res.ResponseBody)
		floors := body["floors"].([]any)
		if len(floors) != 5 {
			t.Fatalf("unexpected person floor count: %#v", floors)
		}
		base := floors[0].(map[string]any)["data"].(map[string]any)
		for _, key := range []string{"commonPopup", "commonPopup_dynamic", "floatLayer"} {
			if _, ok := base[key]; ok {
				t.Fatalf("%s was not removed: %#v", key, base)
			}
		}
		if len(base["commonTips"].([]any)) != 0 || len(base["commonWindows"].([]any)) != 0 {
			t.Fatalf("popup arrays were not cleared: %#v", base)
		}
		nodes := floors[1].(map[string]any)["data"].(map[string]any)["nodes"].([]any)
		first := nodes[0].([]any)
		if len(first) != 2 || first[0].(map[string]any)["functionId"] != "applezhushou" || first[1].(map[string]any)["functionId"] != "huanletaojin" {
			t.Fatalf("first tool group was not filtered/sorted: %#v", first)
		}
		second := nodes[1].([]any)
		if len(second) != 1 || second[0].(map[string]any)["functionId"] != "wenyisheng" {
			t.Fatalf("second tool group was not filtered: %#v", second)
		}
		order := floors[2].(map[string]any)["data"].(map[string]any)["commentRemindInfo"].(map[string]any)["infos"].([]any)
		if len(order) != 0 {
			t.Fatalf("comment reminders were not cleared: %#v", order)
		}
		user := floors[3].(map[string]any)["data"].(map[string]any)
		if _, ok := user["newPlusBlackCard"]; ok {
			t.Fatalf("newPlusBlackCard was not removed: %#v", user)
		}
	})

	t.Run("start", func(t *testing.T) {
		resp := jdJSONResponse(`{"images":[{"x":1}],"showTimesDaily":5,"keep":true}`)
		res := engine.TestRule(context.Background(), rule, "response", jdAPIRequest("start"), resp)
		body := decodeJDLoonJSON(t, res.ResponseBody)
		if len(body["images"].([]any)) != 0 || body["showTimesDaily"] != float64(0) {
			t.Fatalf("splash ads were not removed: %#v", body)
		}
	})

	t.Run("welcomeHome", func(t *testing.T) {
		resp := jdJSONResponse(`{"floorList":[{"type":"float"},{"type":"recommend"},{"type":"searchIcon"}],"webViewFloorList":[{"x":1}],"keep":true}`)
		res := engine.TestRule(context.Background(), rule, "response", jdAPIRequest("welcomeHome"), resp)
		body := decodeJDLoonJSON(t, res.ResponseBody)
		floors := body["floorList"].([]any)
		if len(floors) != 1 || floors[0].(map[string]any)["type"] != "recommend" {
			t.Fatalf("home floors were not filtered: %#v", floors)
		}
		if len(body["webViewFloorList"].([]any)) != 0 {
			t.Fatalf("webViewFloorList was not cleared: %#v", body["webViewFloorList"])
		}
	})
}
