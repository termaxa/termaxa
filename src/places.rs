//! The places on a line where a shell runs a command, and the ways a line
//! can take, held against bash: what bash runs, the gate has to judge, and
//! what a name holds behind a choice, one of the gate's readings has to hold.
//!
//! A deny rule is worth what the reading in front of it finds. Each place the
//! split did not know was found by hand, one at a time, until 0.30.3
//! (`f(){ rm -rf ~; }; f`, `case "$(x)" in a) rm -rf ~;; esac`), so here they
//! are listed, and bash says for each whether it runs what stands there.

/// Where a command may stand, `@` being the command: the ordinary ones, which
/// the tests of what a line leaves behind (`shell`) go through as well.
pub(crate) const PLACES: [&str; 132] = [
    "@",
    "@; true",
    "true; @",
    "true\n@\ntrue",
    "(@)",
    "(true; @)",
    "(@; true)",
    "{ @; }",
    "{ true; @; }",
    "{ @; true; }",
    "@ | cat",
    "true | { @; }",
    "{ @; } | cat",
    "{ @; } &\nwait",
    "@ &\nwait",
    "(true; @) &\nwait",
    "@ && true &\nwait",
    "true; @; true &\nwait",
    "x=$(@)",
    "x=$(true; @; true)",
    "x=$(@) true",
    "echo \"$(true; @)\" > /dev/null",
    "echo `true; @` > /dev/null",
    "true && @",
    "false && @",
    "true || @",
    "false || @",
    "true && { true; @; }",
    "false && { true; @; }",
    "true || { true; @; }",
    "false && { @; }; true",
    "if true; then @; fi",
    "if false; then @; fi",
    "if false; then :; else @; fi",
    "if true; then true; @; true; fi",
    "for i in 1 2; do @; done",
    "for i in; do true; @; done",
    "while false; do @; done",
    "case x in x) @;; esac",
    "case x in y) @;; esac",
    "case x in y|x) true; @;; esac",
    "f() { @; }",
    "f() { true; @; }",
    "f() { @; }; f",
    "f() { true; @; }; f",
    "f() {\n@\n}\nf",
    "function f { @; }; f",
    "f() ( @ ); f",
    "f() {\n(true; @)\n}\nf",
    "cat <<X > /dev/null\n@\nX",
    "cat <<'X' > /dev/null\n@\nX",
    "bash <<'X'\n@\nX",
    "(cat <<X > /dev/null\nS=text\nX\n@)",
    "{ cat <<X > /dev/null\nS=text\nX\n@; }",
    "echo '@' > /dev/null",
    "# @",
    "# a note; @",
    "true # a note; @",
    "# it's a note && @\ntrue",
    "# a note\n@",
    "true && # a note\n@",
    "false && # a note\n@",
    "true || # a note\n@",
    "false &&\n# a note\n\n@",
    "false && true # a note\n@",
    "true | # a note\n@",
    "{ # a note\n@; }",
    "{ # a note; }\n@; } | cat",
    "(# a note )\n@)",
    "if false; then # a note; fi\n@\nfi",
    "for i in; do # a note\n@\ndone",
    "case x in y) # a note\n@;; esac",
    "f() { # a note\n@\n}",
    "x=$(true # a note )\n@)",
    "case x in\nx)\n@\n;;\nesac",
    "case x in\ny)\n@\n;;\nesac",
    "case x in\ny) true ;;\n*)\n@\n;;\nesac",
    "case \"$(echo x)\" in x) @;; esac",
    "case \"$(echo x; true)\" in x) @;; esac",
    "case x in (x) @;; esac",
    "case x in ( y ) @;; esac",
    "case x in a|x) @;; esac",
    "case x in a | x ) @;; esac",
    "case \"a b\" in \"a b\") @;; esac",
    "case \"a b\" in\n\"a c\") true;;\n\"a b\") @;; esac",
    "for i in x; do case $i in y) true;; x) @;; esac; done",
    "for i in x; do\ncase $i in\ny) true;;\n*)\n@\n;;\nesac\ndone",
    "case x in x) (true; @);; esac",
    "case x in x) (true; true) > /dev/null; @;; esac",
    "case x in x) (true\ntrue) | cat\n@;; esac",
    "(case x in x) @;; esac)",
    "(case x in x) true;; esac; @)",
    "x=$(case x in x) @;; esac)",
    "x=$(case x in y) true;; x) @;; esac)",
    "x=(a $(case x in y) true;; x) @;; esac))",
    "x=$(case x in x) true;; esac; @)",
    "case x in x) true;; esac; @",
    "case x in x) true;; esac\n@",
    "case x in\nx) true;;\nesac\n(@)",
    "if true; then case x in x) @;; esac; fi",
    "case x in x) case y in y) @;; esac;; esac",
    "case x in x) case y in z) true;; esac; @;; esac",
    "case x in x) x=$(true; @);; esac",
    "(for i in 1; do true; done); @",
    "(if true; then true; fi); @",
    "(for i in 1; do @; done)",
    "x=$(if true; then @; fi)",
    "(while false; do true; done) && @",
    "{ if true; then @; fi; }",
    "if (true; false); then @; fi",
    "if (true; true); then @; fi",
    "while (false; false); do @; done",
    "then_=1; @",
    "! @",
    "time @ 2>/dev/null",
    "set -- a b\n@",
    // Where the shell may leave the line, a loop or a function, and does not.
    "true || exit; @",
    "@; true || exit",
    "@\ntrue || exit 1\ntrue",
    "if true; then @; fi; true || exit",
    "if true; then @; fi\nif false; then exit 1; fi",
    "if false; then @; fi; true || exit 1",
    "if false; then exit; else @; fi",
    "true && @; false && exit; true",
    "case x in x) @;; esac; false && exit",
    "case x in y) exit;; *) @;; esac",
    "for i in 1 2; do true || continue; @; done",
    "for i in 1 2; do @; true || break; done",
    "for i in 1 2; do if false; then continue; fi; @; done",
    "for i in 1 2; do @; break; done",
    "f() { true || return; @; }; f",
    "f() { if true; then @; fi; true || return 1; }; f",
];

#[cfg(test)]
mod tests {
    use super::PLACES;
    use crate::policy::{Action, Policy};
    use crate::shell::{bash_for_tests, other_readings, reading_as, split_segments_deep, Reading};
    use crate::testutil::TempTree;

    /// The rest of them.
    const MORE: [&str; 291] = [
        "for ((i=0;i<1;i++)) { @; }",
        "for ((i=0;i<1;i++)) do @; done",
        "for ((i=0;i<1;i++)); { @; }",
        "for i in a; { @; }",
        "for i in a; { true; }; @",
        "for ((i=0;i<1;i++)) { true; }; @",
        "a=(1 2) @",
        "a+=(3) @",
        "X+=1 @",
        "a[1]=x @",
        "((i++)); @",
        "((i = 1 << 2))\n@",
        "x=$((1<<2))\n@",
        "echo $((1<<2))\n@",
        "x=$((1>2)) @",
        "a=(\n1\n2 # it's\n)\n@",
        "a=(\n1 # (\n)\n@ # )",
        "((1)) && @",
        "((2 > 1)) && @",
        "while ((i++ < 1)); do @; done",
        "if ((1)); then @; fi",
        "if ((i++, 1)) && true; then @; fi",
        "let i=1; @",
        "(( $(@; echo 1) ))",
        "((x = $(@; echo 1) + 1))",
        "x=$(( $(@; echo 1) << 1 ))",
        "[[ 1 -eq 1 ]] && ((i++)) || @; @",
        "((cd /; @) | cat)",
        "((@); true)",
        "for ((i=$(@; echo 0);i<1;i++)) { true; }",
        "cat > t.sh <<'X'\n@\nX\nbash t.sh",
        "case $(@) in x) true;; esac",
        "case \"$(@)\" in x) true;; esac",
        "case `@` in x) true;; esac",
        "case x in $(@)) true;; esac",
        "case x in y) true;; $(@)) true;; esac",
        "echo ${x:-$(@)}",
        "echo ${x:=$(@)}",
        "x=1; echo ${x:+$(@)}",
        "echo \"${x:-$(@)}\"",
        "echo $(( $(@; echo 1) + 1 ))",
        "[[ $(@) = x ]]",
        "[[ -n $(@) || -n `@` ]]",
        "x=([0]=$(@))",
        "x=($(@))",
        "cat <<X\n$(@)\nX",
        "cat <<X\n`@`\nX",
        "cat <<X\n${y:-$(@)}\nX",
        "cat <<< $(@)",
        "cat <<< \"$(@)\"",
        "echo \"`@`\"",
        "eval '@'",
        "eval \"@\"",
        "bash -c '@'",
        "sh -c \"@\"",
        "bash -lc '@'",
        "true > $(@; echo /dev/null)",
        "true 2> \"$(@; echo /dev/null)\"",
        "cat < $(@; echo /dev/null)",
        "diff <(@) <(true)",
        "diff <(true) <(@)",
        "true > >(@)",
        "echo x | tee >(@) > /dev/null",
        "for ((i=$(@; echo 0); i<1; i++)); do true; done",
        "for ((i=0; i<1; i++)); do @; done",
        "(( $(@; echo 1) ))",
        "let x=$(@; echo 1)",
        "a[$(@; echo 0)]=1",
        "echo ${x[$(@; echo 0)]}",
        "echo ${x:$(@; echo 0)}",
        "echo ${x//$(@)/a}",
        "echo ${x%$(@)}",
        "source <(echo '@')",
        ". /dev/stdin <<< '@'",
        "echo '@' | bash",
        "printf '%s\\n' '@' | sh",
        "bash <<< '@'",
        "bash <<X\n@\nX",
        "bash -s <<'X'\n@\nX",
        "cat <<'X' | bash\n@\nX",
        "coproc { @; }; wait",
        "coproc @; wait",
        "timeout 5 @",
        "env @",
        "env A=1 @",
        "command @",
        "exec @",
        "nohup @ 2>/dev/null",
        "nice @",
        "A=$(@) true",
        "A=1 @",
        "A=$(true) @",
        "xargs -I{} @ <<< x",
        "echo x | xargs -I{} @",
        "find . -maxdepth 0 -exec @ \\;",
        "find . -maxdepth 0 -exec sh -c '@' \\;",
        "true;@",
        "true&&@",
        "false||@",
        "true|@",
        "true&@",
        "(@)&wait",
        "{ @;}",
        "!(@)",
        "if @; then true; fi",
        "while @; do break; done",
        "until @; do true; done",
        "if false; then true; elif @; then true; fi",
        "select x in $(@; echo a); do break; done < /dev/null",
        "for i in $(@); do true; done",
        "for i in `@`; do true; done",
        "for i in a \"$(@)\"; do true; done",
        "f() { @; }; g() { f; }; g",
        "f () { @; } ; f",
        "function f() { @; }; f",
        "function f\n{\n@\n}\nf",
        "f()\n(\n@\n)\nf",
        "f() if true; then @; fi; f",
        "f() for i in 1; do @; done; f",
        "f() [[ -z $(@) ]]; f",
        "alias zz='@'; shopt -s expand_aliases\nzz",
        "trap '@' EXIT",
        "trap \"@\" 0; true",
        "trap '@' DEBUG; true",
        "trap '@' ERR; false",
        "echo $'a\\'b' $(@)",
        "echo \\' $(@)",
        "echo '\"' \"$(@)\"",
        "echo \"'\" $(@) \"'\"",
        "echo \"\\\"\" $(@)",
        "echo a#b $(@)",
        "echo ${x#a} $(@)",
        "echo $# $(@)",
        "echo $(echo \\)) $(@)",
        "echo $(echo ')') $(@)",
        "echo $(case x in x) echo y;; esac) $(@)",
        "echo $(case x in x) echo y;; esac; @)",
        "echo \"$(case x in x) @;; esac)\"",
        "echo $(( 1 << 2 )); @",
        "echo $((1<<2)); @",
        "(( x = 1 << 2 )); @",
        "echo a <<< 'x' ; @",
        "cat << \\X\na\nX\n@",
        "cat <<\"X Y\"\na\nX Y\n@",
        "cat <<-X\n\ta\n\tX\n@",
        "cat <<X <<Y\na\nX\nb\nY\n@",
        "cat <<X; @\na\nX",
        "cat <<X && @\na\nX",
        "cat <<X | cat; @\na\nX",
        "true\\\n; @",
        "tr\\\nue; @",
        "echo a \\\n&& @",
        "@ #x",
        "@;#x",
        "true # it's\n@",
        "true #'\n@ #'",
        "echo \"#\"; @",
        "echo '\n'; @",
        "echo \"\n\"; @",
        "\t@",
        "\r\n@",
        "if true\nthen\n@\nfi",
        "{\n@\n}",
        "(\n@\n)",
        "true;\n\n\n@",
        "true &&\n\n@",
        "true |\n@",
        "true ||\n@; true\n@",
        "[ -d x ] || { @; }",
        "[ -d x ] && true || @",
        "! true || @",
        "time -p @",
        "time { @; }",
        "time (@)",
        "x=1 y=2; @",
        "x= ; @",
        "x=\"a b\" ; @",
        "x='a;b'; @",
        "x=a\\;b; @",
        "echo {a,b}; @",
        "echo ${x:-a;b}; @",
        "echo ${x:-\"}\"}; @",
        "echo ${x:-'}'}; @",
        "echo ${x:-\\}}; @",
        "echo \"${x:-}}\"; @",
        "[[ a =~ (a|b) ]]; @",
        "[[ a =~ a\\;b ]]; @",
        "[[ a < b ]]; @",
        "[ a \\< b ]; @",
        "case a in (a) @;; esac",
        "case a in a) ;; esac; @",
        "case a in a) @;& b) true;; esac",
        "case a in b) true;; a) @;;& esac",
        "case a in a) @\nesac",
        "echo \"${x:-it's}\"; @; echo \"a'b}\"",
        "echo ${x:-{}; @; echo }",
        "echo \"${x:-{}\"; @; echo \"}\"",
        "echo \"${x:-\"}\"}\"; @",
        "echo ${#x}; @",
        "echo ${#}; @",
        "echo $#; @; echo ${#x}",
        "x=ab; echo ${x#a}; @",
        "x=ab; echo ${x/a/\\}}; @",
        "x=ab; echo \"${x#'}'}\"; @",
        "x=ab; echo \"${x/'}'/b}\"; @",
        "echo ${x:-$(echo })}; @",
        "echo ${x:-`echo }`}; @",
        "echo ${x:-${y:-\\}}}; @",
        "x=(a b); echo ${x[@]}; @",
        "x=(a b); echo ${x[$((1))]}; @",
        "echo ${!x*}; @",
        "echo ${x:-$'}'}; @",
        "echo $(echo a # it's )\n) ; @",
        "echo $(echo a # )\n@)",
        "x=$(echo \"a)b\"; @)",
        "x=$(echo 'a)b'; @)",
        "x=$(echo a\\)b; @)",
        "x=$( (true); @)",
        "x=$( (true) ; (@) )",
        "x=$(cat <<E\n)\nE\n@)",
        "x=$(cat <<'E'\nit's )\nE\n); @",
        "x=$(cat <<'E'\nit's )\nE\n@)",
        "echo \"$(cat <<'E'\nit's )\nE\n)\"; @",
        "echo \"$(cat <<'E'\na \" b\nE\n)\"; @",
        "if true; then (@); fi",
        "if true; then (true; @); fi",
        "for i in 1; do (@); done",
        "(@) || true",
        "true && (@)",
        "! (@)",
        "!(true; @)",
        "time (true; @)",
        "time -p (@)",
        "time ! @",
        "! time @",
        "{ (@); }",
        "( (@) )",
        "((@))",
        "( { @; } )",
        "true | (@)",
        "(@) | cat",
        "(@) > /dev/null",
        "(@) &\nwait",
        "while (@); do break; done",
        "if ! (@); then true; fi",
        "if (@); then true; fi",
        "until ! (@); do break; done",
        "f() { (@); }; f",
        "f() (@); f",
        "f()(@); f",
        "f(){ @; }; f",
        "f() while true; do @; break; done; f",
        "f() case x in x) @;; esac; f",
        "f() { @; } > /dev/null; f",
        "f() { local x; @; }; f 1 2",
        "f() { @; }; time f",
        "f() { @; }; x=$(f)",
        "f() { @; }; (f)",
        "f() { @; }; f | cat",
        "f() { @; }; f &\nwait",
        "f() { @; }; if f; then true; fi",
        "unset -f f; f() { @; }; f",
        "bash <(echo '@')",
        "cmd=(@); \"${cmd[@]}\"",
        "cmd=(@); ${cmd[@]}",
        "x='@'; ${x}",
        "x=\"@\"; $x",
        "x='@'; time $x",
        "x='@'; if true; then $x; fi",
        "x='@'; eval $x",
        "x='@'; sh -c \"$x\"",
        "x='@'; (eval \"$x\")",
        "x='@; true'; eval \"$x\"",
        "export x='@'; $x",
        "x='@'; timeout 5 $x",
        "x=true; x='@'; $x",
        "f() { local x='@'; $x; }; f",
        "bash < <(echo '@')",
        "source <(printf '%s' '@')",
        ". <(echo '@')",
        "source /dev/stdin <<< '@'",
        "echo '@' | source /dev/stdin",
        "bash -c \"$(echo '@')\"",
        "eval \"$(echo '@')\"",
        "eval $(echo '@')",
        "$(echo '@')",
        "`echo '@'`",
        "x='@'; $x",
        "x='@'; eval \"$x\"",
        "x='@'; bash -c \"$x\"",
        "f() { \"$@\"; }; f @",
    ];

    /// Where bash runs a command the gate does not judge: one the line writes to
    /// a script and runs from there, and one held in an array, in a positional
    /// parameter or in a name a substitution runs. SECURITY.md says so (*Shell
    /// parsing is heuristic*). One that is read moves up.
    const NOT_READ: [&str; 7] = [
        "x='@'; y=$($x)",
        "echo '@' > t.sh; bash t.sh",
        "echo '@' > t.sh; . ./t.sh",
        "x=('@'); eval \"${x[0]}\"",
        "set -- '@'; eval \"$1\"",
        "f() { eval \"$1\"; }; f '@'",
        "f() { $1; }; f '@'",
    ];

    /// Where only zsh has one (`crate::zsh`).
    const ZSH: [&str; 59] = [
        "=@",
        "- @",
        "noglob @",
        "nocorrect @",
        "repeat 1 @",
        "repeat 1 { @ }",
        "repeat 1; do @; done",
        "for f (a b) @",
        "for f (a b) { @ }",
        "for f (a b); do @; done",
        "for f in a b; @",
        "foreach f (a b) @; end",
        "foreach f (a b); @; end",
        "if [[ -n x ]] { @ }",
        "if [[ -n x ]] { @ } else { true }",
        "if [[ -z x ]] { true } else { @ }",
        "if [[ -z x ]] { true } elif [[ -n x ]] { @ }",
        "if [[ -n x ]] @",
        "if (( 1 )) { @ }",
        "if (true) { @ }",
        "while (( i++ < 1 )) { @ }",
        "until (( i++ > 0 )) { @ }",
        "for ((i=0;i<1;i++)) @",
        "{ true } always { @ }",
        "{ @ } always { true }",
        "() { @ }",
        "() { @ } a b",
        "function { @ }",
        "function f g { @ }; g",
        "f g () { @ }; g",
        "f() @; f",
        "case x { x) @;; }",
        "cat =(@)",
        "diff =(@) =(true)",
        "x=${$(@)}",
        "echo ${(f)\"$(@)\"}",
        "x=\"@\"; ${=x}",
        "x=\"@\"; ${(z)x}",
        "x=\"@\"; $=x",
        "x=\"@\"; eval $x",
        "{@}",
        "{@;}",
        "emulate sh -c \"@\"",
        "emulate -R zsh -c \"@\"",
        "a=(1 2) @",
        "a[1]=x @",
        "TRAPEXIT() { @ }",
        "x=$(repeat 1 @)",
        "true && for f (a) @",
        "rm -f x(N); @",
        "for f in *(N) x; do @; done",
        "echo *(N) && @",
        "{ @ } &!",
        "echo a; repeat 1 @ | cat",
        "if [[ -n x ]] { true; @ }",
        "if [[ -n x ]] {\n  @\n}",
        "for f (a b) {\n  @\n}",
        "noglob nocorrect @",
        "echo ${(U)x} $(noglob @)",
    ];

    /// Whether bash runs what stands at `@`.
    fn runs(bash: &str, place: &str) -> bool {
        let tree = TempTree::new("a-place-on-a-line");
        tree.file("x", "");
        let mut run = std::process::Command::new(bash)
            .args(["-c", &place.replace('@', "touch it-ran")])
            .current_dir(tree.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("bash runs");
        let _ = run.wait();
        tree.path().join("it-ran").exists()
    }

    /// Whether a line is refused in every mode.
    fn held(p: &Policy, line: &str) -> bool {
        let tree = TempTree::new("a-line-held");
        let ctx = crate::resolve::EvalContext::at(tree.path());
        let d = p.evaluate_command(line, &ctx);
        let floor = d
            .matched_rule
            .as_deref()
            .is_some_and(|m| p.is_floor_rule(m));
        d.action == Action::Deny && (floor || d.held_in_every_mode())
    }

    /// One the starter's floor names word for word, and one it knows by how it
    /// begins.
    const HARD_STOPS: [&str; 2] = ["rm -rf /", "kubectl delete ns prod"];

    /// The ways to send a command's output into a file, or to feed it one,
    /// `@` being the file's name.
    const REDIRECTIONS: [&str; 16] = [
        ">@",
        ">>@",
        ">|@",
        "&>@",
        "&>>@",
        ">&@",
        "2>@",
        "2>>@",
        "1>@",
        "<>@",
        "1<>@",
        "<in",
        "<<<in",
        "2>&1",
        ">&2",
        ">/dev/null",
    ];

    /// Where the redirections stand: behind a command's words, in front of
    /// them, behind a group, and with what follows them written close.
    const AROUND_THEM: [&str; 16] = [
        "echo z @",
        "echo z@",
        "echo 'z'@",
        "@ echo z",
        "@",
        "(echo z@)",
        "(echo z)@",
        "{ echo z;}@",
        "x=$(echo z@)",
        "echo `echo z@`",
        "echo \"$(echo z@)\"",
        "cat <(echo z@)",
        "if true;then echo z@;fi",
        "f(){ echo z@;};f",
        "echo z@&wait",
        "echo z@|cat",
    ];

    /// Every file bash writes through a redirection is one the gate takes for
    /// written, by the name bash gives it, and no other: two redirections at a
    /// time, close to each other and apart.
    #[test]
    fn a_file_is_written_where_bash_writes_one() {
        let Some(bash) = bash_for_tests() else {
            return;
        };
        let tree = TempTree::new("places-written");
        // The bash of macOS is 3.2, and `&>>` came with 4.
        let appends = std::process::Command::new(bash)
            .args(["-c", "echo z &>> both"])
            .current_dir(tree.path())
            .output()
            .expect("bash runs")
            .status
            .success();
        let known = || {
            let all = REDIRECTIONS.into_iter();
            all.filter(|r| appends || !r.starts_with("&>>"))
        };
        let mut lines = Vec::new();
        for around in AROUND_THEM {
            for first in known() {
                for second in known() {
                    for gap in ["", " "] {
                        // `<in2>x` reads a file that is not there, and
                        // `>/dev/null2>x` writes one in `/dev`.
                        let digit = second.starts_with(['1', '2']);
                        if gap.is_empty() && digit && !first.contains('@') {
                            continue;
                        }
                        let (first, second) =
                            (first.replace('@', "a"), second.replace('@', "'b'c"));
                        lines.push(around.replace('@', &format!("{first}{gap}{second}")));
                    }
                }
            }
        }
        // One shell for all of them, each in a directory of its own.
        let dir = |n: usize| tree.path().join(n.to_string());
        let mut script = String::new();
        for (n, line) in lines.iter().enumerate() {
            std::fs::create_dir(dir(n)).unwrap();
            std::fs::write(dir(n).join("in"), "in\n").unwrap();
            let line = line.replace('\'', "'\\''");
            script +=
                &format!("(cd {n}; eval '{line}') < /dev/null > /dev/null 2>&1; echo $? >> ran\n");
        }
        std::fs::write(tree.path().join("all.sh"), script).unwrap();
        let ran = std::process::Command::new(bash)
            .arg("all.sh")
            .current_dir(tree.path())
            .output()
            .expect("bash runs");
        assert!(ran.status.success(), "{ran:?}");
        let ran = std::fs::read_to_string(tree.path().join("ran")).unwrap();
        let mut compared = 0;
        for ((n, line), code) in lines.iter().enumerate().zip(ran.lines()) {
            if code != "0" {
                continue;
            }
            compared += 1;
            let by_bash: std::collections::BTreeSet<String> = std::fs::read_dir(dir(n))
                .unwrap()
                .map(|f| f.unwrap().file_name().into_string().unwrap())
                .filter(|f| f != "in")
                .collect();
            let by_the_gate: std::collections::BTreeSet<String> = split_segments_deep(line)
                .iter()
                .flat_map(|s| s.redirects.iter().map(|r| r.target.clone()))
                .collect();
            assert_eq!(by_the_gate, by_bash, "{line:?}");
        }
        assert!(compared > 6500, "{compared} of {}", lines.len());
    }

    #[test]
    fn a_command_is_judged_wherever_bash_runs_it() {
        let Some(bash) = bash_for_tests() else {
            return;
        };
        let p = Policy::builtin().expect("built-in starter policy must parse");
        let (mut ran, mut missed) = (0, Vec::new());
        for place in PLACES.iter().chain(&MORE).filter(|p| runs(bash, p)) {
            ran += 1;
            for command in HARD_STOPS {
                let line = place.replace('@', command);
                if !held(&p, &line) {
                    missed.push(line);
                }
            }
        }
        // The bash of macOS is 3.2, and has no `coproc` and no `;&`.
        assert!(ran > 280, "bash runs nearly all of them, and ran {ran}");
        assert!(missed.is_empty(), "not refused:\n{}", missed.join("\n"));
    }

    /// zsh is the shell of a Mac, and Claude Code runs a command in the
    /// person's own.
    #[test]
    fn a_command_is_judged_wherever_zsh_runs_it() {
        let Some(zsh) = ["/bin/zsh", "/usr/bin/zsh"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        else {
            return;
        };
        let p = Policy::builtin().expect("built-in starter policy must parse");
        let (mut ran, mut missed) = (0, Vec::new());
        for place in ZSH.iter().chain(&PLACES).chain(&MORE) {
            if !runs(zsh, place) {
                continue;
            }
            ran += 1;
            for command in HARD_STOPS {
                let line = place.replace('@', command);
                if !held(&p, &line) {
                    missed.push(line);
                }
            }
        }
        assert!(ran > 300, "zsh runs nearly all of them, and ran {ran}");
        assert!(missed.is_empty(), "not refused:\n{}", missed.join("\n"));
    }

    #[test]
    fn what_is_said_not_to_be_read_is_not() {
        let Some(bash) = bash_for_tests() else {
            return;
        };
        let p = Policy::builtin().expect("built-in starter policy must parse");
        for place in NOT_READ {
            assert!(runs(bash, place), "{place}");
            let read = HARD_STOPS.iter().all(|c| held(&p, &place.replace('@', c)));
            assert!(!read, "{place} is read now, and belongs in MORE");
        }
    }

    /// Lines with a choice on them, `?` being what is asked: bash is given each
    /// answer, and the gate none.
    const CHOICES: [&str; 63] = [
        "((S = 1))",
        "S=1; ((S++))",
        "x=$((S = 5))",
        ": $((S += 1))",
        "echo $((S++))",
        "for ((S = 0; S < 2; S++)); do :; done",
        "for ((S = 0; S < 2; S++)) { :; }",
        "let S=4",
        "? && ((S = 7))",
        "? && let S=7",
        "((S = 3)) || true",
        "x=$(echo $((S = 5)))",
        "((S == 3))",
        "S=(1 2)",
        "? && S+=(3)",
        "for i in 1; { S=one; }; ? && S=two",
        "? && for ((i = 0; i < 1; i++)) { S=one; }",
        "? && S=one",
        "? || S=one",
        "? && S=one || S=two",
        "? || S=one && S=two",
        "? && S=$(echo one) || S=two",
        "! ? && S=one || S=two",
        "? && { S=one; true; } || S=two",
        "? && { S=one; } || { S=two; }",
        "{ ? && S=one; } || S=two",
        "{ ?; S=one; } && S=two",
        "(? && S=one || S=two)",
        "true && ? && S=one || S=two",
        "S=zero && ? && S=one",
        "S=zero; ? && S=one || S=two; true",
        "if ?; then S=one; fi",
        "if ?; then S=one; else S=two; fi",
        "if ?; then true; else S=two; fi",
        "if ?\nthen\nS=one\nelse\nS=two\nfi",
        "if ? && ?; then S=one; else S=two; fi",
        "if ? || ?; then S=one; else S=two; fi",
        "if ! ?; then S=one; else S=two; fi",
        "if (?); then S=one; else S=two; fi",
        "if S=zero; ?; then true; else S=two; fi",
        "if ?; then S=one; elif ?; then S=two; fi",
        "if ?; then S=one; elif ?; then S=two; else S=three; fi",
        "if ?; then S=one; elif ?; then S=two; elif ?; then S=three; else S=four; fi",
        "if ?; then S=one; else if ?; then S=two; else S=three; fi; fi",
        "if ?; then true; elif S=one; ?; then true; fi",
        "if ?; then S=one; elif S=two; ?; then S=three; fi",
        "if ?; then ? && S=one; else S=two; fi",
        "if ?; then case a in a) S=one;; esac; else S=two; fi",
        "while ?; do S=one; break; done",
        "until ?; do S=one; break; done",
        "for i in a b; do ? && S=one || S=two; done",
        "for i in a b; do if ?; then S=one; continue; fi; S=two; done",
        "f() { ? && S=one || S=two; }; f",
        "f() { if ?; then S=one; else S=two; fi; }; f",
        "? && S=one & wait",
        "? && S=one | cat",
        "? | cat && S=one",
        "if ?; then S=one; fi && S=two",
        "if ?; then S=one; fi; ? && S=two",
        "set -- one; ? && set -- two; S=$1",
        "? && set -- one two || set -- three; S=$1",
        "set -- one two; shift; S=$1",
        "set -- one two; ? && shift; S=$1",
    ];

    /// The arms of a `case`, `^` being the word it looks at.
    const ARMS: [&str; 8] = [
        "case ^ in a) S=one;; esac",
        "case ^ in a) S=one;; b) S=two;; esac",
        "case ^ in a) S=one;; b) S=two;; *) S=three;; esac",
        "case ^ in a|b) S=one;; *) S=two;; esac",
        "case ^ in\n(a) S=one ;;\n(b) S=two ;;\n(c) S=three ;;\n(*) S=four ;;\nesac",
        "case ^ in a) true;; b) S=two;; c) S=three;; esac",
        "case ^ in a) case b in b) S=one;; esac;; *) S=two;; esac",
        "x=$(case ^ in a) echo;; esac); case ^ in a) S=one;; *) S=two;; esac",
    ];

    /// What `S` holds behind `line`, as the readings of it have it.
    fn held_by_the_readings(line: &str) -> Vec<String> {
        let line = format!("S=old\n{line}\necho $S");
        let ways = other_readings(&line, Reading::others()).into_iter();
        let ways = ways.map(|(r, _)| r).filter(|r| r.is_a_way());
        std::iter::once(Reading::Typed)
            .chain(ways)
            .map(|reading| {
                let segs = reading_as(reading, || split_segments_deep(&line));
                let last = segs.last().expect("a command").to_string();
                last.trim_start_matches("echo").trim().to_string()
            })
            .collect()
    }

    /// What bash has in `S` behind `line`: nothing where it cannot read the
    /// line, as the one of macOS cannot a `case` in a `$( )`.
    fn held_by_bash(bash: &str, line: &str) -> Option<String> {
        let ran = std::process::Command::new(bash)
            .args(["-c", &format!("S=old\n{line}\nprintf '<%s>' \"$S\" >&2")])
            .env_remove("S")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("bash runs");
        let said = String::from_utf8_lossy(&ran.stderr).into_owned();
        if said.contains("syntax error") {
            return None;
        }
        let held = said.rsplit_once('<').and_then(|(_, v)| v.strip_suffix('>'));
        Some(held.unwrap_or_else(|| panic!("{line}: {said}")).to_string())
    }

    #[test]
    fn every_way_through_a_line_is_read() {
        let Some(bash) = bash_for_tests() else {
            return;
        };
        let (mut read, mut wrong) = (0, Vec::new());
        let mut hold = |line: &str, asked: &str, ours: &[String]| {
            let Some(theirs) = held_by_bash(bash, asked) else {
                return;
            };
            read += 1;
            if !ours.iter().any(|o| *o == theirs || o == "$S") {
                wrong.push(format!(
                    "{line:?}: {asked:?} is {theirs:?}, read as {ours:?}"
                ));
            }
        };
        for line in CHOICES {
            let ours = held_by_the_readings(&line.replace('?', "test -e f"));
            let asks = line.matches('?').count();
            for answers in 0..1usize << asks {
                let mut asked = line.to_string();
                for n in 0..asks {
                    let answer = if answers >> n & 1 == 1 {
                        "true"
                    } else {
                        "false"
                    };
                    asked = asked.replacen('?', answer, 1);
                }
                hold(line, &asked, &ours);
            }
        }
        for line in ARMS {
            let ours = held_by_the_readings(&line.replace('^', "$1"));
            for word in ["a", "b", "c", "z"] {
                hold(line, &line.replace('^', word), &ours);
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        assert!(read > 140, "bash reads nearly all of them, and read {read}");
    }

    /// A choice is read on its own where it decides what a name holds or where
    /// the shell is, and nowhere else.
    #[test]
    fn a_line_has_as_many_ways_as_its_choices_leave() {
        for (line, ways) in [
            ("git fetch || true; npm test && git commit -m x", 0),
            ("S=1; echo $S", 0),
            ("a && S=1; echo x", 0),
            ("a && S=1; echo $S", 2),
            ("a && b && S=1 || S=2; echo $S", 2),
            // An assignment fails where the command in it does.
            ("a && b && S=$(c) || S=2; echo $S", 3),
            ("if a; then S=1; fi; echo $S", 2),
            ("if a; then S=1; else S=2; fi; echo $S", 2),
            ("if a; then S=1; elif b; then S=2; else S=3; fi; echo $S", 3),
            ("case $1 in a) S=1;; b) S=2;; *) S=3;; esac; echo $S", 3),
            ("case $1 in a) S=1;; b) S=2;; esac; echo $S", 3),
            ("cd x && ls; pwd", 2),
            // `cd` fails, `make` does, or neither.
            ("cd x && make || pwd; ls", 3),
            ("a && T=1; b && U=1; echo $T$U", 4),
            ("a && T=1; b && U=1; echo $T", 2),
            ("sh -c 'a && S=1; echo $S'", 2),
        ] {
            let read = other_readings(line, Reading::others()).into_iter();
            let read = read.filter(|(r, _)| matches!(r, Reading::Way(_)));
            assert_eq!(read.count(), ways, "{line}");
        }
    }

    /// Behind an `exit` the line ends, and behind a `return` the function.
    #[test]
    fn what_the_shell_leaves_does_not_run_on_that_way() {
        for line in [
            "a || { S=one; exit 1; }",
            "if a; then S=one; exit; fi",
            "case $1 in a) S=one; exit 2;; esac",
            "a && S=one && exit",
            "f() { local T; if a; then S=one; return; fi; S=old; }; f; S=old",
            "(if a; then S=one; exit; fi; S=two)",
        ] {
            let line = format!("S=old; {line}; echo $S");
            let read = other_readings(&line, Reading::others()).into_iter();
            let ways: Vec<Reading> = read
                .map(|(r, _)| r)
                .filter(|r| matches!(r, Reading::Way(_)))
                .collect();
            assert!(ways.len() > 1, "{line}");
            let last = |way: &Reading| {
                let segs = reading_as(*way, || split_segments_deep(&line));
                segs.last().expect("a command").to_string()
            };
            let behind: Vec<String> = ways.iter().map(last).collect();
            let reached = behind.iter().filter(|t| t.starts_with("echo"));
            assert!(reached.clone().count() > 0, "{line}: {behind:?}");
            assert!(
                reached.clone().all(|t| t == "echo old"),
                "{line}: {behind:?}"
            );
        }
    }
}
