use anyhow::{Result, ensure};
use cipherdrop::{Control, Event, Job, Transfer};
fn main() -> Result<()> {
    let mut args: Vec<_> = std::env::args_os().collect();
    let resume = args.get(1).is_some_and(|x| x == "--resume");
    if resume {
        args.remove(1);
    }
    ensure!(
        args.len() >= 4 && (args[1] == "send" || args[1] == "receive"),
        "drop-cli [--resume] send|receive IPv4 PATH [PATH ...] [chacha]"
    );
    let chacha = args.len() > 4
        && args
            .last()
            .is_some_and(|s| s == "chacha" || s == "--chacha");
    let paths = &args[3..args.len() - usize::from(chacha)];
    let transfer = if args[1] == "send" {
        Transfer::Send(paths.iter().map(Into::into).collect())
    } else {
        ensure!(paths.len() == 1, "请指定一个接收目录");
        Transfer::Receive(paths[0].clone().into())
    };
    let job = Job {
        transfer,
        ip: args[2].to_string_lossy().parse()?,
        chacha,
    };
    let result = job.run(
        std::sync::Arc::new(Control::with_resume(resume)),
        |code| {
            println!("CODE {code}");
            eprintln!("核对另一端的六位码，确认一致后输入该码继续");
            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;
            ensure!(input.trim() == code, "已取消");
            Ok(())
        },
        |event| {
            if let Event::Complete(path) = event {
                println!("OK {}", path.display())
            }
        },
    )?;
    println!("{result}");
    Ok(())
}
