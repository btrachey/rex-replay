# Rex Replay

Parse the output of commands and extract useful information you may want to
have pasted into your next command prompt. A common example is the output of
`git push`. If your remote forge sends back a URL for opening a pull request,
this plugin will parse that URL, automatically prepend `open`, and paste the
full result into your next command line, e.g.

``` bash
$ git push
Enumerating objects: 5, done.
...
remote: Create a pull request for 'branch-name' on GitHub by visiting:
remote:      https://github.com/org/repo/pull/new/branch-name
remote:
To https://github.com/org/repo.git
 * [new branch]          branch-name -> branch-name

$ <trigger plugin here>
$ open https://github.com/org/repo/pull/new/branch-name
```

By default, the plugin binds `ctrl+b>l` ("last output") and `ctrl+b>q`
("queue") under a tmux-style prefix.

A port of [btrachey/wezterm-replay](https://github.com/btrachey/wezterm-replay)
to [Rex](https://www.superlogical.com/rex/). It needs **no shell
integration**: unlike the WezTerm plugin, which reads semantic zones, this
one captures the pane's screen + scrollback through Rex's terminal block API
(`com.superlogical.terminal.format`, paged via `blob_read`) and searches it
newest-first.

## Install

Rex has no official plugin manager yet, so install is a git clone plus one
line in `~/.config/rex/init.lua` (the same file as your keybindings). The
plugin lives under the XDG data dir at
`$XDG_DATA_HOME/rex/plugins/rex-replay` (default
`~/.local/share/rex/plugins/rex-replay`):

```sh
mkdir -p ~/.local/share/rex/plugins
git clone https://github.com/btrachey/rex-replay ~/.local/share/rex/plugins/rex-replay
```

Then add to `init.lua`:

```lua
dofile((os.getenv('XDG_DATA_HOME') or (os.getenv('HOME') .. '/.local/share'))
  .. '/rex/plugins/rex-replay/plugin/init.lua')
  .setup()
```

Reload the configuration:

```sh
rex config reload
```

`setup()` is load-time only (it registers actions and bindings), so the
usual `rex config reload` picks up everything, including code updates after
a `git pull` — the loader drops cached copies of its own modules first.

## Customizing

Change the trigger keys (they are bound under `prefix_key`):

```lua
local replay = dofile((os.getenv('XDG_DATA_HOME') or (os.getenv('HOME') .. '/.local/share'))
  .. '/rex/plugins/rex-replay/plugin/init.lua')
replay.setup({
  prefix_key = 'ctrl+b',  -- the prefix; default 'ctrl+b'
  replay_key = 'l',       -- capture + extract + pick; default 'l'
  recall_key = 'q',       -- re-open the last extraction's list; default 'q'
})
```

### Custom Extractors

The following extractors are built-in:

* Commands inside backtick spans
* URLs, bracketed forms first, with trailing punctuation stripped and an
  `open` prefix

Extractors take the format of

```lua
{
  label = 'my_custom_extractor',  -- shown as the item's subtitle in the picker
  icon = 'globe',                 -- optional rex.ui.pick icon name
  prefix = 'prefix_string',       -- prepended to the match, with a space
  postfix = 'postfix_string',     -- appended to the match, with a space
  pattern = 'ABC%-%d+',           -- a Lua pattern; capture group 1 is the match
  display = function(s) ... end,  -- optional; transforms the shown title
}
```

or, when a pattern is not enough,

```lua
{
  label = 'numbers_only',
  extractor = function(s)
    local matches = {}
    for m in string.gmatch(s, '%d%d+') do
      table.insert(matches, m)
    end
    return matches -- string[]
  end,
}
```

`pattern` and `extractor` are mutually exclusive. Add them under `extractors
=`; custom extractors are consulted first, so their items rank above the
defaults at equal position:

```lua
replay.setup({
  extractors = {
    { label = 'tickets', prefix = 'jira view', pattern = 'ABC%-%d+' },
  },
})
```

### Full Customization

`skip_keybinds` keeps the plugin from binding anything; bind the action
names yourself. Bind by name, not by a Lua function: `rex.ui.pick` only
works inside an action's `run`, so a key-bound wrapper function would make
the picker silently fail.

```lua
local replay = dofile((os.getenv('XDG_DATA_HOME') or (os.getenv('HOME') .. '/.local/share'))
  .. '/rex/plugins/rex-replay/plugin/init.lua')
replay.setup({ skip_keybinds = true })
rex.bind('ctrl+alt+r', 'replay_command')
rex.bind('ctrl+alt+k', 'replay_recall')
```

The actions are registered as `replay_command` and `replay_recall`, so they
also appear in the command palette and can run with
`rex do replay_command -s SESSION -b BLOCK`.

The module also returns `replay.replay(ctx)` and `replay.recall(ctx)` for
driving the flow from scripts (`rex do`) or other actions. They show the
picker, so — same rule as above — call them only from an action's `run` or a
script, never from a key-bound function.

## Recall

If the extractors match more than one text segment, you get Rex's command
palette to choose from (type to filter). Rows show the match itself without
the `open ` prefix or scheme, and long matches are elided in the middle —
head and tail, where URLs actually differ, both survive the palette's
fixed-width row. What gets typed at the prompt is always the full command
including the prefix. The list stays cached — in
`$XDG_CACHE_HOME/rex-replay/cache.json` — so `ctrl+b>q` can offer the other
matches again after you used the first one, until the next replay replaces
the cache. Like the WezTerm plugin, a list of exactly one match is typed
straight to the prompt without asking.

## Summaries (`fm`)

With more than one match, the row titles are replaced with short action
summaries — `open PR feat-login in web` instead of the raw URL — generated
by the macOS on-device `fm` CLI (Apple Foundation Models; nothing leaves
the machine). All items go through one batched `fm respond` call, and each
item carries the terminal line it was found on — a bare URL is ambiguous,
but the surrounding output ("remote: Create a pull request for 'feat-x'
…", "Strapi is running …") usually names the action outright. The prompt
instructs the model to answer one line per item with a specific label —
verb plus identifying object — shorter than the picker row (43
characters); anything longer is elided locally anyway. Under each summary the quieter `subtitle` line shows the raw
elided command, and the extractor label (`URIs`, `backticks`, …) sits at
the far end of the row (`detail`); rows without a summary show the raw
command as the title and no subtitle, so a row never prints the same
string twice. Only the displayed title changes: what gets typed at the
prompt, and what the recall cache re-serves, is always the full command.

The plugin degrades silently — any row whose summary is missing, refused,
or a duplicate of another row keeps its raw elided title, and if `fm` is
missing or errors the whole list falls back to raw titles (three hard
failures stop further calls until the next config reload). A single
auto-typed match never calls the model.

Tune it under `summarize =`:

```lua
replay.setup({
  summarize = {
    enabled = true,          -- default true; false keeps raw titles
    cmd = { 'fm', 'respond' }, -- argv prefix for the call; --model system
                             -- --no-stream -i <instructions> <prompt> are
                             -- appended to it
    chars = 43,              -- length limit stated in the prompt (and enforced)
    timeout = 10,            -- HARD CAP on seconds the picker waits for fm;
                             -- scales down for small batches (4 + 0.5/label),
                             -- never past this. Raise it to trade promptness
                             -- for labels on big lists; lower it (or use
                             -- enabled = false) for zero fm delay.
    max_items = 24,          -- items past this keep raw titles
  },
  title_width = nil,         -- cells for raw-title elision; default ~43,
                             -- the palette row width measured in Rex for
                             -- Mac. Raise it to test client rendering.
  prompt_pattern = nil,      -- Lua pattern matched per line; anchor it to
                             -- col 0 (e.g. '^╰╼ ' for a powerline starship
                             -- prompt — the capture trims trailing spaces,
                             -- so a '❯ ' style pattern never matches, and
                             -- an unanchored one false-positives on output
                             -- that merely contains the glyph). Set it to
                             -- parse only the last output zone: the capture
                             -- is split at prompt lines and only the text
                             -- from the second-to-last prompt line on is
                             -- parsed; recall then serves a per-scope cache
                             -- file so scoped and full lists never
                             -- cross-serve.
})
```

The summaries are generated once, at replay time, and stored in the recall
cache — `ctrl+b>q` shows the same labels without a second model call.

## How it differs from the WezTerm plugin

* **No shell integration required.** Rex parses OSC 133 marks server-side
  for its own prompt jumps but exposes none to Lua, so the plugin derives
  the boundary itself: pass an anchored prompt_pattern (e.g. '^╰╼ ') to
  parse only the last output zone, split at prompt lines in the capture —
  the WezTerm plugin's previous-command zone, without a server API. Anchor
  it to col 0: unanchored patterns false-positive on output containing the
  prompt glyph. Without it the whole capture is scanned, newest first (the
  filter box tames long lists).
* Backtick matching is per-line and non-greedy, so ``run `a` and `b` ``
  yields two items instead of one blob spanning both.
* URLs are deduplicated and stripped of trailing punctuation.
* Actions are prefixed (`replay_command`/`replay_recall`) because Rex's
  action palette and `rex do` share one flat namespace.

## Development

The suite stubs the `rex` global and drives capture, extraction, the picker
paths, and the recall cache:

```sh
lua test/replay_test.lua
```

Rex embeds Lua 5.1; the module sticks to 5.1 spellings (`f:read('*a')`, no
`os.execute`/`io.popen` — use `rex.exec`). The suite runs on any lua ≥ 5.1.

Layout mirrors the WezTerm plugin:

```
plugin/init.lua            loader + setup()
plugin/rex_replay/
  capture.lua              terminal.format + blob_read paging
  extractors.lua           built-ins, validation, newest-first ranking
  actions.lua              replay_command / replay_recall
  summarizer.lua           fm action summaries for picker titles
  util.lua                 logging, UTF-8-safe tail cut, recall cache
test/replay_test.lua       stubbed-rex suite
```

## License

MIT
