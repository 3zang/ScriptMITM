package rules

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/scriptmitm/scriptmitm/internal/flow"
)

var errScriptTimeout = errors.New("script execution timed out")

type respondSpec struct {
	Status  int
	Headers http.Header
	Body    []byte
}

type scriptExec struct {
	action   string
	stop     bool
	response respondSpec
	duration time.Duration
	errText  string
	logs     []string
}

type bodyState struct {
	data      []byte
	modified  bool
	truncated *bool
}

func (e *Engine) execute(ctx context.Context, rule Rule, phase string, req *RequestInput, resp *ResponseInput) scriptExec {
	start := time.Now()
	exec := scriptExec{action: ActionContinue}
	if err := ctx.Err(); err != nil {
		exec.errText = err.Error()
		exec.duration = time.Since(start)
		return exec
	}
	program, err := e.programFor(rule)
	if err != nil {
		exec.errText = truncateError(err.Error())
		exec.duration = time.Since(start)
		return exec
	}

	rt := goja.New()
	rt.SetMaxCallStackSize(256)
	timeout := rule.EffectiveTimeout(e.defaultTimeout, e.maxTimeout)
	timer := time.AfterFunc(timeout, func() {
		rt.Interrupt(errScriptTimeout)
	})
	defer func() {
		timer.Stop()
		rt.ClearInterrupt()
	}()

	logs := make([]string, 0, 4)
	responded := false
	var response respondSpec
	stopped := false

	ctxObj := rt.NewObject()
	_ = ctxObj.Set("flow", rt.ToValue(map[string]any{
		"id": req.FlowID, "clientIp": req.ClientIP, "scheme": req.Scheme,
		"protocol": req.Protocol, "host": req.Host, "port": req.Port, "method": req.Method,
	}))
	_ = ctxObj.Set("log", func(call goja.FunctionCall) goja.Value {
		for _, arg := range call.Arguments {
			if len(logs) >= 100 {
				break
			}
			logs = append(logs, truncateLog(jsValueString(rt, arg)))
		}
		return goja.Undefined()
	})
	_ = ctxObj.Set("stop", func(goja.FunctionCall) goja.Value {
		stopped = true
		return goja.Undefined()
	})
	_ = ctxObj.Set("respond", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			panic(rt.NewGoError(errors.New("ctx.respond 需要响应对象")))
		}
		spec, err := parseRespondObject(rt, call.Arguments[0])
		if err != nil {
			panic(rt.NewGoError(err))
		}
		response = spec
		responded = true
		return goja.Undefined()
	})

	reqBody := &bodyState{data: append([]byte(nil), req.Body...), truncated: &req.BodyTruncated}
	reqObj := rt.NewObject()
	_ = reqObj.Set("method", req.Method)
	_ = reqObj.Set("url", req.URL)
	_ = reqObj.Set("scheme", req.Scheme)
	_ = reqObj.Set("host", req.Host)
	_ = reqObj.Set("port", req.Port)
	_ = reqObj.Set("path", req.Path)
	_ = reqObj.Set("query", req.Query)
	_ = reqObj.Set("clientIp", req.ClientIP)
	_ = reqObj.Set("bodyTruncated", req.BodyTruncated)
	_ = reqObj.Set("bodySize", len(req.Body))
	_ = reqObj.Set("headers", headersToJS(rt, req.Headers))
	attachBodyMethods(rt, reqObj, reqBody)
	_ = ctxObj.Set("request", reqObj)

	var respBody *bodyState
	var respObj *goja.Object
	if resp != nil {
		respBody = &bodyState{data: append([]byte(nil), resp.Body...), truncated: &resp.BodyTruncated}
		respObj = rt.NewObject()
		_ = respObj.Set("status", resp.Status)
		_ = respObj.Set("headers", headersToJS(rt, resp.Headers))
		_ = respObj.Set("bodyTruncated", resp.BodyTruncated)
		_ = respObj.Set("bodySize", len(resp.Body))
		attachBodyMethods(rt, respObj, respBody)
		_ = ctxObj.Set("response", respObj)
	}

	handlerName := "onRequest"
	if phase == "response" {
		handlerName = "onResponse"
	}

	var returned goja.Value
	var runErr error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				if err, ok := recovered.(error); ok {
					runErr = err
				} else {
					runErr = fmt.Errorf("%v", recovered)
				}
			}
		}()
		if _, err := rt.RunProgram(program); err != nil {
			runErr = err
			return
		}
		handler := rt.Get(handlerName)
		if handler == nil || goja.IsUndefined(handler) || goja.IsNull(handler) {
			return
		}
		fn, ok := goja.AssertFunction(handler)
		if !ok {
			runErr = fmt.Errorf("%s 不是函数", handlerName)
			return
		}
		returned, runErr = fn(goja.Undefined(), ctxObj)
	}()

	if runErr != nil {
		exec.errText = truncateError(runErr.Error())
	}

	if jsHeaders := reqObj.Get("headers"); jsHeaders != nil && !goja.IsUndefined(jsHeaders) && !goja.IsNull(jsHeaders) {
		req.Headers = jsHeadersToGo(rt, jsHeaders)
	}
	if reqBody.modified {
		req.Body = append([]byte(nil), reqBody.data...)
		req.BodyModified = true
		req.BodyTruncated = false
	}
	if resp != nil && respObj != nil {
		if status := respObj.Get("status"); status != nil && !goja.IsUndefined(status) && !goja.IsNull(status) {
			resp.Status = int(status.ToInteger())
		}
		if jsHeaders := respObj.Get("headers"); jsHeaders != nil && !goja.IsUndefined(jsHeaders) && !goja.IsNull(jsHeaders) {
			resp.Headers = jsHeadersToGo(rt, jsHeaders)
		}
		if respBody.modified {
			resp.Body = append([]byte(nil), respBody.data...)
			resp.BodyModified = true
			resp.BodyTruncated = false
		}
	}

	if returned != nil && !goja.IsUndefined(returned) && !goja.IsNull(returned) {
		if err := applyReturnValue(rt, returned, phase, &responded, &response, &stopped); err != nil {
			exec.errText = truncateError(err.Error())
		}
	}

	exec.stop = stopped
	exec.logs = logs
	exec.duration = time.Since(start)
	if responded {
		exec.action = ActionRespond
		exec.response = response
	} else if exec.errText != "" {
		exec.action = "error"
	}
	return exec
}

func applyReturnValue(rt *goja.Runtime, value goja.Value, phase string, responded *bool, response *respondSpec, stopped *bool) error {
	obj := value.ToObject(rt)
	if obj == nil {
		return nil
	}
	action := ""
	if actionValue := obj.Get("action"); actionValue != nil && !goja.IsUndefined(actionValue) && !goja.IsNull(actionValue) {
		action = strings.ToLower(strings.TrimSpace(actionValue.String()))
	}
	switch action {
	case ActionRespond:
		spec, err := parseRespondObject(rt, value)
		if err != nil {
			return err
		}
		*response = spec
		*responded = true
	case "stop":
		*stopped = true
	case ActionContinue, "":
		if phase == "request" {
			status := obj.Get("status")
			if status != nil && !goja.IsUndefined(status) && !goja.IsNull(status) && status.ToInteger() > 0 {
				spec, err := parseRespondObject(rt, value)
				if err != nil {
					return err
				}
				*response = spec
				*responded = true
			}
		}
	default:
		return fmt.Errorf("不支持的 action: %q", action)
	}
	return nil
}

func parseRespondObject(rt *goja.Runtime, value goja.Value) (respondSpec, error) {
	spec := respondSpec{Status: 200, Headers: make(http.Header)}
	obj := value.ToObject(rt)
	if obj == nil {
		return spec, errors.New("响应对象无效")
	}
	if status := obj.Get("status"); status != nil && !goja.IsUndefined(status) && !goja.IsNull(status) {
		spec.Status = int(status.ToInteger())
	}
	if spec.Status < 100 || spec.Status > 599 {
		return spec, fmt.Errorf("无效的 HTTP 状态码: %d", spec.Status)
	}
	if headers := obj.Get("headers"); headers != nil && !goja.IsUndefined(headers) && !goja.IsNull(headers) {
		spec.Headers = jsHeadersToGo(rt, headers)
	}
	if body := obj.Get("body"); body != nil && !goja.IsUndefined(body) && !goja.IsNull(body) {
		switch exported := body.Export().(type) {
		case string:
			spec.Body = []byte(exported)
		case []byte:
			spec.Body = append([]byte(nil), exported...)
		default:
			raw, err := jsonStringify(rt, body)
			if err != nil {
				return spec, err
			}
			spec.Body = []byte(raw)
		}
	}
	return spec, nil
}

func attachBodyMethods(rt *goja.Runtime, obj *goja.Object, state *bodyState) {
	_ = obj.Set("bodyText", func(goja.FunctionCall) goja.Value {
		return rt.ToValue(string(state.data))
	})
	_ = obj.Set("bodyBase64", func(goja.FunctionCall) goja.Value {
		return rt.ToValue(base64.StdEncoding.EncodeToString(state.data))
	})
	_ = obj.Set("json", func(goja.FunctionCall) goja.Value {
		if len(state.data) == 0 {
			return goja.Null()
		}
		var value any
		if err := json.Unmarshal(state.data, &value); err != nil {
			panic(rt.NewGoError(fmt.Errorf("body 不是有效 JSON: %w", err)))
		}
		return rt.ToValue(value)
	})
	_ = obj.Set("setBody", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			state.data = nil
		} else {
			switch exported := call.Arguments[0].Export().(type) {
			case string:
				state.data = []byte(exported)
			case []byte:
				state.data = append([]byte(nil), exported...)
			default:
				state.data = []byte(call.Arguments[0].String())
			}
		}
		state.modified = true
		if state.truncated != nil {
			*state.truncated = false
		}
		return goja.Undefined()
	})
	_ = obj.Set("setBodyBase64", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			state.data = nil
		} else {
			decoded, err := base64.StdEncoding.DecodeString(call.Arguments[0].String())
			if err != nil {
				panic(rt.NewGoError(fmt.Errorf("无效的 base64: %w", err)))
			}
			state.data = decoded
		}
		state.modified = true
		if state.truncated != nil {
			*state.truncated = false
		}
		return goja.Undefined()
	})
	_ = obj.Set("setJson", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			state.data = []byte("null")
		} else {
			raw, err := jsonStringify(rt, call.Arguments[0])
			if err != nil {
				panic(rt.NewGoError(err))
			}
			state.data = []byte(raw)
		}
		state.modified = true
		if state.truncated != nil {
			*state.truncated = false
		}
		return goja.Undefined()
	})
}

func jsonStringify(rt *goja.Runtime, value goja.Value) (string, error) {
	jsonObj := rt.Get("JSON")
	if jsonObj == nil {
		return "", errors.New("JSON 不可用")
	}
	stringify, ok := goja.AssertFunction(jsonObj.ToObject(rt).Get("stringify"))
	if !ok {
		return "", errors.New("JSON.stringify 不可用")
	}
	result, err := stringify(jsonObj, value)
	if err != nil {
		return "", err
	}
	if goja.IsUndefined(result) {
		return "null", nil
	}
	return result.String(), nil
}

func headersToJS(rt *goja.Runtime, headers http.Header) *goja.Object {
	obj := rt.NewObject()
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values := headers[key]
		if len(values) == 1 {
			_ = obj.Set(key, values[0])
			continue
		}
		arr := rt.NewArray()
		for i, value := range values {
			_ = arr.Set(strconv.Itoa(i), value)
		}
		_ = obj.Set(key, arr)
	}
	return obj
}

func jsHeadersToGo(rt *goja.Runtime, value goja.Value) http.Header {
	out := make(http.Header)
	obj := value.ToObject(rt)
	if obj == nil {
		return out
	}
	for _, key := range obj.Keys() {
		item := obj.Get(key)
		if item == nil || goja.IsUndefined(item) || goja.IsNull(item) {
			continue
		}
		canonical := http.CanonicalHeaderKey(strings.TrimSpace(key))
		if canonical == "" {
			continue
		}
		if exported, ok := item.Export().([]any); ok {
			for _, entry := range exported {
				out.Add(canonical, fmt.Sprint(entry))
			}
			continue
		}
		if exported, ok := item.Export().([]string); ok {
			for _, entry := range exported {
				out.Add(canonical, entry)
			}
			continue
		}
		out.Add(canonical, item.String())
	}
	return out
}

func jsValueString(rt *goja.Runtime, value goja.Value) string {
	if value == nil || goja.IsUndefined(value) || goja.IsNull(value) {
		return "null"
	}
	if exported := value.Export(); exported != nil {
		if raw, err := json.Marshal(exported); err == nil {
			return string(raw)
		}
	}
	return value.String()
}

func truncateError(value string) string {
	if len(value) > 1500 {
		return value[:1500] + "..."
	}
	return value
}

func truncateLog(value string) string {
	if len(value) > 1000 {
		return value[:1000] + "..."
	}
	return value
}

// Keep strconv imported on older Goja builds where ToInteger helpers differ.
var _ = strconv.Itoa
var _ = flow.RuleHit{}
