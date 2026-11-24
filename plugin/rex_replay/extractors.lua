-- Extraction: turn captured text into pick-ready items, freshest first.

local util = require('rex_replay.util')

local MAX_ITEMS = 250 -- rex.ui.pick takes at most 2,000; 250 is plenty

-- Picker title elision budget in cells; nil keeps util.elide_middle's
-- default (~43, measured in Rex for Mac). Exposed via setup{title_width=}
-- for testing whether the client renders wider.
local title_width = nil

local function set_title_width(n)
  title_width = n
end

-- Rex parses OSC 133 shell-integration marks server-side for its own
-- prompt jumps but exposes none to Lua, so the last-prompt boundary comes
-- from the capture text itself: lines whose text matches prompt_pattern are
-- prompt lines, and the text from the second-to-last one on is the last
-- output zone — what wezterm-replay reads from a semantic zone.
local prompt_pattern = nil

local function set_prompt_pattern(p)
  prompt_pattern = p
end

-- Cache/recall scope tag; nil keeps the unscoped path and file.
local function current_scope()
  if prompt_pattern == nil then
    return nil
  end
  return 'last_prompt'
end

local function last_output_zone(text)
  if prompt_pattern == nil then
    return text
  end
  local prev, cur, pos, n = nil, nil, 1, #text
  while pos <= n do
    local nl = text:find('\n', pos, true)
    local stop = (nl or n + 1) - 1
    if text:sub(pos, stop):find(prompt_pattern) then
      prev, cur = cur, pos
    end
    if nl == nil then
      break
    end
    pos = nl + 1
  end
  if prev == nil then
    return '' -- fewer than two prompt lines: nothing completed yet
  end
  return text:sub(prev)
end

-- An extractor: { label = string, icon = string?, prefix = string?,
--                 postfix = string?, pattern = string } or
--                { ..., patterns = string[], clean = fun(string): string } or
--                { ..., extractor = fun(s: string): string[] }

-- Characters a URL cannot really end with in command output.
local url_trailing = {}
for _, c in ipairs { '.', ',', ';', ':', '!', '?', ')', ']', '}', '"', "'", '`' } do
  url_trailing[c:byte()] = true
end

local function trim_url(s)
  local finish = #s
  while finish > 0 and url_trailing[s:byte(finish)] do
    finish = finish - 1
  end
  return s:sub(1, finish)
end

-- The palette truncates long titles at a client-fixed width, and every
-- built-in URL shareable the same 'https://' lead; drop it (and the 'open '
-- prefix, which the title never needs — id keeps the full command).
local function display_url(s)
  return (s:gsub('^%w+://', ''))
end

local default_extractors = {
  -- commands inside `backticks`, one per line
  {
    label = 'backticks',
    icon = 'code',
    pattern = '`([^`\r\n]+)`',
  },
  -- URLs, bracketed forms first so the brackets don't ride along
  {
    label = 'URIs',
    icon = 'link',
    prefix = 'open',
    clean = trim_url,
    display = display_url,
    patterns = {
      '%((%w+://%S+)%)',
      '%[(%w+://%S+)%]',
      '%{(%w+://%S+)%}',
      '%<(%w+://%S+)%>',
      '%w+://%S+',
    },
  },
}

-- All matches of a Lua pattern in s, with positions, without gmatch so the
-- byte offset survives for the newest-first ordering. Kept whole; the caller
-- trims to the LAST MAX_ITEMS so a flood of matches cannot bury the freshest.
local function find_all(s, pattern)
  local out = {}
  local init = 1
  while true do
    local a, b, cap = s:find(pattern, init)
    if a == nil then
      break
    end
    out[#out + 1] = { text = cap or s:sub(a, b), pos = a }
    init = (b >= a) and (b + 1) or (a + 1)
  end
  return out
end

-- Mirrors the wezterm plugin's validation: exactly one of `extractor` or
-- `pattern` (or, Rex-side only, `patterns`).
local function validate(ex, idx)
  local has_fn = ex.extractor ~= nil
  local has_pat = ex.pattern ~= nil or ex.patterns ~= nil
  local who = ex.label or ('index ' .. idx)
  if has_fn and has_pat then
    error('[replay] cannot define both `extractor` and `pattern`; ' .. who)
  end
  if not has_fn and not has_pat then
    error('[replay] must define at least one of `extractor` or `pattern`; ' .. who)
  end
end

local function normalize(ex)
  if ex.pattern and not ex.patterns then
    ex.patterns = { ex.pattern }
  end
  return ex
end

local active_extractors = {}

local function set_extractors(custom)
  active_extractors = {}
  for _, ex in ipairs(custom or {}) do
    active_extractors[#active_extractors + 1] = normalize(ex)
  end
  for _, ex in ipairs(default_extractors) do
    active_extractors[#active_extractors + 1] = normalize(ex)
  end
  return active_extractors
end

-- Surrounding line of the match, handed to the summarizer as context: a
-- bare URL carries almost no signal (is it a PR, a clone hint, a docs
-- page?), but the terminal output around it usually says exactly that
-- ("remote: Create a pull request for 'branch' ...", "Strapi is running
-- at ..."). Whitespace-collapsed, windowed around the match.
local function line_context(text, pos, match_len)
  if pos < 0 then
    return nil -- custom function extractors report no position
  end
  local n = #text
  local s = pos
  while s > 1 do
    local c = text:sub(s - 1, s - 1)
    if c == '\n' or c == '\r' then
      break
    end
    s = s - 1
  end
  local e = pos + (match_len or 1) - 1
  while e < n do
    local c = text:sub(e + 1, e + 1)
    if c == '\n' or c == '\r' then
      break
    end
    e = e + 1
  end
  -- window around the match so a huge line doesn't flood the prompt
  if e - s > 220 then
    local mid = pos + math.floor((match_len or 1) / 2)
    s = math.max(s, mid - 110)
    e = math.min(e, mid + 110)
  end
  local line = text:sub(s, e):gsub('[\r\n\t]', ' '):gsub('%s+', ' ')
  line = util.trim(line)
  if line == '' then
    return nil
  end
  return line
end

-- Returns pick-ready items: freshest first, deduped on the final label.
local function extract_all(text)
  text = last_output_zone(text)
  local items, seen, seq = {}, {}, 0
  for _, ex in ipairs(active_extractors) do
    local found = {}
    if ex.extractor then
      local ok, list = pcall(ex.extractor, text)
      if not ok then
        util.log_warn('extractor ' .. (ex.label or '?') .. ' failed: ' .. tostring(list))
      else
        for _, t in ipairs(type(list) == 'table' and list or {}) do
          if type(t) == 'string' then
            found[#found + 1] = { text = t, pos = -1 } -- custom fns report no position
          end
        end
      end
    else
      for _, pat in ipairs(ex.patterns) do
        for _, m in ipairs(find_all(text, pat)) do
          found[#found + 1] = m
        end
      end
    end
    for _, m in ipairs(found) do
      local t = util.trim(util.strip_returns(m.text))
      if ex.clean then
        t = util.trim(ex.clean(t))
      end
      if t ~= '' then
        local label = (ex.prefix and (ex.prefix .. ' ') or '') .. t .. (ex.postfix and (' ' .. ex.postfix) or '')
        local item = seen[label]
        if item then
          -- keep the single entry but rank by its NEWEST occurrence, so a
          -- URL reprinted minutes later sorts with recent output, not with
          -- the ancient line it first appeared on
          if m.pos > item.pos then
            item.pos = m.pos
            item.seq = seq
            item.ctxline = line_context(text, m.pos, #m.text)
            seq = seq + 1
          end
        else
          -- The palette is client-sized (≈43 cells in Rex for Mac) and
          -- end-truncates, which always discards the distinguishing suffix.
          -- So the title shows only the match — id keeps the full command
          -- with prefix/postfix for typing — and long matches are elided in
          -- the MIDDLE: head and tail survive, and that is where matches
          -- actually differ (e.g. two PR URLs under one repo). The
          -- extractor label sits in `detail` (far end of the row); the
          -- summarizer fills `subtitle` with the raw command under fm
          -- labels, so a row never prints the same string twice.
          item = {
            id = label,
            title = util.elide_middle(ex.display and ex.display(t) or t, title_width),
            detail = ex.label,
            icon = ex.icon,
            pos = m.pos,
            seq = seq,
            ctxline = line_context(text, m.pos, #m.text),
          }
          seq = seq + 1
          seen[label] = item
          items[#items + 1] = item
        end
      end
    end
  end
  -- newest first; extraction order breaks ties
  table.sort(items, function(a, b)
    if a.pos ~= b.pos then
      return a.pos > b.pos
    end
    return a.seq < b.seq
  end)
  -- keep only the freshest; matches beyond MAX_ITEMS are ancient scrollback
  for i = #items, MAX_ITEMS + 1, -1 do
    items[i] = nil
  end
  -- pick/cache shape: drop the ranking fields; ctxline drops separately
  -- after the summarizer has consumed it (see strip_context)
  for _, item in ipairs(items) do
    item.pos, item.seq = nil, nil
  end
  return items
end

return {
  default_extractors = default_extractors,
  validate = validate,
  set_extractors = set_extractors,
  set_title_width = set_title_width,
  set_prompt_pattern = set_prompt_pattern,
  current_scope = current_scope,
  extract_all = extract_all,
  MAX_ITEMS = MAX_ITEMS,
}
