// ScriptMitm JD Loon-compatible template.
// Suggested rule match:
//   hostRegex: ^(api\.m\.jd\.com|[A-Za-z0-9_]{32}\.jddebug\.com)$
//   pathRegex: ^/(client\.action|diagnose)$
//   timeoutMs: 1000
function jdQueryParam(query, name) {
  var parts = String(query || "").split("&");
  for (var i = 0; i < parts.length; i++) {
    var part = parts[i];
    if (!part) continue;
    var pos = part.indexOf("=");
    var key = pos >= 0 ? part.slice(0, pos) : part;
    var value = pos >= 0 ? part.slice(pos + 1) : "";
    try {
      key = decodeURIComponent(key.split("+").join(" "));
      value = decodeURIComponent(value.split("+").join(" "));
    } catch (err) {
      // Keep the raw key/value when a malformed query parameter is encountered.
    }
    if (key === name) return value;
  }
  return "";
}

function jdHasOwn(obj, key) {
  return !!obj && Object.prototype.hasOwnProperty.call(obj, key);
}

function jdContains(items, value) {
  for (var i = 0; i < items.length; i++) {
    if (items[i] === value) return true;
  }
  return false;
}

function jdIsApiRequest(ctx) {
  return String(ctx.request.scheme || "").toLowerCase() === "https" &&
    String(ctx.request.host || "").toLowerCase() === "api.m.jd.com" &&
    String(ctx.request.path || "") === "/client.action";
}

function jdIsDebugDiagnose(ctx) {
  var scheme = String(ctx.request.scheme || "").toLowerCase();
  var host = String(ctx.request.host || "").toLowerCase();
  var path = String(ctx.request.path || "");
  var url = String(ctx.request.url || "");
  var suffix = ".jddebug.com";
  if (scheme !== "http" || path !== "/diagnose") return false;
  if (host.slice(-suffix.length) !== suffix) return false;
  var prefix = host.slice(0, host.length - suffix.length);
  return /^[A-Za-z0-9_]{32}$/.test(prefix) && url.indexOf("/diagnose?") >= 0;
}

function jdMapLocal(ctx) {
  if (!jdIsApiRequest(ctx)) return null;
  var functionId = jdQueryParam(ctx.request.query, "functionId");
  if (!/^(searchBoxWord|stationPullService|uniformRecommend[06])$/.test(functionId)) {
    return null;
  }
  ctx.log("JD Map Local", functionId);
  return {
    action: "respond",
    status: 200,
    headers: { "Content-Type": "application/json" },
    body: "{}"
  };
}

function jdRewriteBasicConfig(ctx) {
  if (!jdIsApiRequest(ctx)) return;
  if (jdQueryParam(ctx.request.query, "functionId") !== "basicConfig") return;
  if (ctx.response.bodyTruncated) {
    ctx.log("JD basicConfig skipped: response body truncated");
    return;
  }

  var data;
  try {
    data = ctx.response.json();
  } catch (err) {
    ctx.log("JD basicConfig invalid JSON", String(err));
    return;
  }
  if (!data || typeof data !== "object") return;

  var changed = false;
  var root = data.data;

  if (root && root.JDMessage && root.JDMessage.socketmonitor &&
      typeof root.JDMessage.socketmonitor === "object") {
    var monitor = root.JDMessage.socketmonitor;
    if (jdHasOwn(monitor, "isSocketEstablishedAhead")) {
      monitor.isSocketEstablishedAhead = 0;
      changed = true;
    }
    if (jdHasOwn(monitor, "isSocketReport")) {
      monitor.isSocketReport = 0;
      changed = true;
    }
  }

  if (root && root.JDHttpToolKit && root.JDHttpToolKit.httpdns &&
      typeof root.JDHttpToolKit.httpdns === "object") {
    var httpdns = root.JDHttpToolKit.httpdns;
    if (jdHasOwn(httpdns, "httpdns")) {
      httpdns.httpdns = 0;
      changed = true;
    }
  }

  if (changed) {
    ctx.response.setJson(data);
    ctx.log("JD basicConfig rewritten");
  }
}

function jdRemoveAds(ctx) {
  if (!jdIsApiRequest(ctx)) return;
  var functionId = jdQueryParam(ctx.request.query, "functionId");
  if (!/^(deliverLayer|getTabHomeInfo|myOrderInfo|orderTrackBusiness|personinfoBusiness|start|welcomeHome)$/.test(functionId)) {
    return;
  }
  if (ctx.response.bodyTruncated) {
    ctx.log("JD remove ads skipped: response body truncated", functionId);
    return;
  }

  var obj;
  try {
    obj = ctx.response.json();
  } catch (err) {
    ctx.log("JD remove ads invalid JSON", String(err));
    return;
  }
  if (!obj || typeof obj !== "object") return;

  if (functionId === "deliverLayer" || functionId === "orderTrackBusiness") {
    // Logistics page.
    if (obj.bannerInfo) delete obj.bannerInfo;
    if (obj.floors && obj.floors.length > 0) {
      var deliveryFloors = [];
      for (var i = 0; i < obj.floors.length; i++) {
        var floor = obj.floors[i];
        if (floor && (floor.mId === "banner" || floor.mId === "jdDeliveryBanner")) {
          continue;
        }
        deliveryFloors.push(floor);
      }
      obj.floors = deliveryFloors;
    }
  } else if (functionId === "getTabHomeInfo") {
    // New products page.
    if (obj.result) {
      if (obj.result.iconInfo) delete obj.result.iconInfo;
      if (obj.result.roofTop) delete obj.result.roofTop;
    }
  } else if (functionId === "myOrderInfo") {
    // Orders page.
    if (obj.floors && obj.floors.length > 0) {
      var orderFloors = [];
      for (var j = 0; j < obj.floors.length; j++) {
        var orderFloor = obj.floors[j];
        if (orderFloor && (orderFloor.mId === "bannerFloor" ||
            orderFloor.mId === "bpDynamicFloor" ||
            orderFloor.mId === "plusFloor")) {
          continue;
        }
        if (orderFloor && orderFloor.mId === "virtualServiceCenter" &&
            orderFloor.data && orderFloor.data.virtualServiceCenters &&
            orderFloor.data.virtualServiceCenters.length > 0) {
          var centers = [];
          for (var k = 0; k < orderFloor.data.virtualServiceCenters.length; k++) {
            var center = orderFloor.data.virtualServiceCenters[k];
            if (center && center.serviceList && center.serviceList.length > 0) {
              var cards = [];
              for (var l = 0; l < center.serviceList.length; l++) {
                var card = center.serviceList[l];
                if (card && card.serviceTitle === "精选特惠") continue;
                cards.push(card);
              }
              center.serviceList = cards;
            }
            centers.push(center);
          }
          orderFloor.data.virtualServiceCenters = centers;
        }
        if (orderFloor && orderFloor.mId === "customerServiceFloor" &&
            orderFloor.data && orderFloor.data.moreText) {
          delete orderFloor.data.moreIcon;
          delete orderFloor.data.moreIcon_dark;
          orderFloor.data.moreText = " ";
        }
        orderFloors.push(orderFloor);
      }
      obj.floors = orderFloors;
    }
  } else if (functionId === "personinfoBusiness") {
    // Personal page.
    if (obj.floors && obj.floors.length > 0) {
      var personFloors = [];
      var removeFloors = [
        "bigSaleFloor",
        "buyOften",
        "newAttentionCard",
        "newBigSaleFloor",
        "newStyleAttentionCard",
        "newsFloor",
        "noticeFloor",
        "recommendfloor"
      ];
      for (var m = 0; m < obj.floors.length; m++) {
        var personFloor = obj.floors[m];
        if (personFloor && jdContains(removeFloors, personFloor.mId)) {
          continue;
        }
        if (personFloor && personFloor.mId === "basefloorinfo" && personFloor.data) {
          if (personFloor.data.commonPopup) delete personFloor.data.commonPopup;
          if (personFloor.data.commonPopup_dynamic) delete personFloor.data.commonPopup_dynamic;
          if (personFloor.data.commonTips && personFloor.data.commonTips.length > 0) {
            personFloor.data.commonTips = [];
          }
          if (personFloor.data.commonWindows && personFloor.data.commonWindows.length > 0) {
            personFloor.data.commonWindows = [];
          }
          if (personFloor.data.floatLayer) delete personFloor.data.floatLayer;
        } else if (personFloor && personFloor.mId === "iconToolFloor" &&
                   personFloor.data && personFloor.data.nodes &&
                   personFloor.data.nodes.length > 0) {
          var sortLists = [
            "applezhushou",
            "lingjindouxin",
            "dongdongnongchangxin",
            "chongwangwang",
            "kehufuwu",
            "xianzhiguanjia",
            "wenyisheng",
            "jijianfuwu",
            "zhuanzuanhongbao",
            "huanletaojin"
          ];
          var nodes = personFloor.data.nodes;
          if (nodes[0] && nodes[0].length > 0) {
            var firstGroup = [];
            for (var n = 0; n < nodes[0].length; n++) {
              var firstItem = nodes[0][n];
              if (firstItem && jdContains(sortLists, firstItem.functionId)) {
                firstGroup.push(firstItem);
              }
            }
            firstGroup.sort(function (a, b) {
              return sortLists.indexOf(a && a.functionId) - sortLists.indexOf(b && b.functionId);
            });
            nodes[0] = firstGroup;
          }
          if (nodes[1] && nodes[1].length > 0) {
            var secondGroup = [];
            for (var o = 0; o < nodes[1].length; o++) {
              var secondItem = nodes[1][o];
              if (secondItem && jdContains(sortLists, secondItem.functionId)) {
                secondGroup.push(secondItem);
              }
            }
            secondGroup.sort(function (a, b) {
              return sortLists.indexOf(a && a.functionId) - sortLists.indexOf(b && b.functionId);
            });
            nodes[1] = secondGroup;
          }
        } else if (personFloor && personFloor.mId === "orderIdFloor" &&
                   personFloor.data && personFloor.data.commentRemindInfo &&
                   personFloor.data.commentRemindInfo.infos &&
                   personFloor.data.commentRemindInfo.infos.length > 0) {
          personFloor.data.commentRemindInfo.infos = [];
        } else if (personFloor && personFloor.mId === "userinfo" &&
                   personFloor.data && personFloor.data.newPlusBlackCard) {
          delete personFloor.data.newPlusBlackCard;
        }
        personFloors.push(personFloor);
      }
      obj.floors = personFloors;
    }
  } else if (functionId === "start") {
    // Splash ads.
    if (obj.images && obj.images.length > 0) obj.images = [];
    if (obj.showTimesDaily) obj.showTimesDaily = 0;
  } else if (functionId === "welcomeHome") {
    // Home page configuration.
    if (obj.floorList && obj.floorList.length > 0) {
      var removeFloorTypes = [
        "bottomXview",
        "float",
        "photoCeiling",
        "ruleFloat",
        "searchIcon",
        "topRotate",
        "tabBarAtmosphere"
      ];
      var homeFloors = [];
      for (var p = 0; p < obj.floorList.length; p++) {
        var homeFloor = obj.floorList[p];
        if (homeFloor && jdContains(removeFloorTypes, homeFloor.type)) continue;
        homeFloors.push(homeFloor);
      }
      obj.floorList = homeFloors;
    }
    if (obj.webViewFloorList && obj.webViewFloorList.length > 0) {
      obj.webViewFloorList = [];
    }
  }

  ctx.response.setJson(obj);
  ctx.log("JD remove ads applied", functionId);
}

function onRequest(ctx) {
  if (jdIsDebugDiagnose(ctx)) {
    ctx.log("JD debug diagnose rejected", ctx.request.url);
    return {
      action: "respond",
      status: 403,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
      body: ""
    };
  }

  var mapped = jdMapLocal(ctx);
  if (mapped) return mapped;
  return { action: "continue" };
}

function onResponse(ctx) {
  jdRewriteBasicConfig(ctx);
  jdRemoveAds(ctx);
  return { action: "continue" };
}
