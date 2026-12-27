#import "ViewController.h"

#import <dlfcn.h>
#import <pthread.h>
#include <stdio.h>
#import <sys/utsname.h>
#import <unistd.h>

#include "SwordExports.h"

typedef int (*exploit_init_fn)(const char *flavor);
typedef int (*sword_kernel_info_fn)(uint64_t *base, uint64_t *slide);
typedef int (*sword_read_kernel_fn)(uint64_t address, void *buffer, size_t size);
typedef int (*sword_post_report_fn)(char *report, size_t report_size);

@interface ViewController ()
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UISegmentedControl *exploitSelector;
@property (nonatomic, strong) UIButton *runButton;
@property (nonatomic, strong) UIButton *clipboardButton;
@property (nonatomic, strong) UIButton *inspectButton;
@property (nonatomic, strong) UIButton *unsandboxButton;
@property (nonatomic, strong) UIButton *restoreButton;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIActivityIndicatorView *activityIndicator;
@property (nonatomic, strong) NSMutableString *pendingLog;
@property (nonatomic) BOOL logCaptureStarted;
@property (nonatomic, strong) dispatch_source_t logSource;
@property (nonatomic) BOOL hasRun;
@property (nonatomic) BOOL postBusy;
@property (nonatomic) void *activeModuleHandle;
@end

@implementation ViewController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.pendingLog = [NSMutableString string];

    UILabel *titleLabel = [[UILabel alloc] init];
    titleLabel.text = @"SwordLab";
    titleLabel.textColor = UIColor.whiteColor;
    titleLabel.font = [UIFont systemFontOfSize:26 weight:UIFontWeightSemibold];

    UILabel *subtitleLabel = [[UILabel alloc] init];
    subtitleLabel.text = @"DarkSword / ClearSword native KRW test";
    subtitleLabel.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    subtitleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightRegular];

    self.exploitSelector = [[UISegmentedControl alloc]
        initWithItems:@[@"DarkSword", @"ClearSword"]];
    self.exploitSelector.selectedSegmentIndex = 0;
    self.exploitSelector.backgroundColor = [UIColor colorWithWhite:0.12 alpha:1.0];
    self.exploitSelector.selectedSegmentTintColor = [UIColor colorWithWhite:0.28 alpha:1.0];
    [self.exploitSelector setTitleTextAttributes:@{NSForegroundColorAttributeName: UIColor.whiteColor}
                                       forState:UIControlStateNormal];
    [self.exploitSelector setTitleTextAttributes:@{NSForegroundColorAttributeName: UIColor.whiteColor}
                                       forState:UIControlStateSelected];

    self.runButton = [self buttonWithTitle:@"Run Exploit" action:@selector(runTapped)];
    self.clipboardButton = [self buttonWithTitle:@"Copy All" action:@selector(copyTapped)];
    self.clipboardButton.backgroundColor = [UIColor colorWithWhite:0.20 alpha:1.0];

    UIButton *clearButton = [self buttonWithTitle:@"Clear" action:@selector(clearTapped)];
    clearButton.backgroundColor = [UIColor colorWithWhite:0.14 alpha:1.0];

    self.inspectButton = [self buttonWithTitle:@"Inspect Self" action:@selector(inspectTapped)];
    self.unsandboxButton = [self buttonWithTitle:@"Unsandbox Self" action:@selector(unsandboxTapped)];
    self.restoreButton = [self buttonWithTitle:@"Restore" action:@selector(restoreTapped)];
    self.inspectButton.backgroundColor = [UIColor colorWithRed:0.20 green:0.42 blue:0.30 alpha:1.0];
    self.unsandboxButton.backgroundColor = [UIColor colorWithRed:0.55 green:0.32 blue:0.12 alpha:1.0];
    self.restoreButton.backgroundColor = [UIColor colorWithWhite:0.20 alpha:1.0];

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.text = @"Ready — one run per app launch";
    self.statusLabel.textColor = [UIColor colorWithWhite:0.70 alpha:1.0];
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    self.statusLabel.numberOfLines = 2;

    self.activityIndicator = [[UIActivityIndicatorView alloc]
        initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.activityIndicator.color = UIColor.whiteColor;
    self.activityIndicator.hidesWhenStopped = YES;

    self.logView = [[UITextView alloc] init];
    self.logView.editable = NO;
    self.logView.selectable = YES;
    self.logView.backgroundColor = [UIColor colorWithRed:0.035 green:0.040 blue:0.050 alpha:1.0];
    self.logView.textColor = [UIColor colorWithRed:0.75 green:0.92 blue:0.80 alpha:1.0];
    self.logView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.logView.textContainerInset = UIEdgeInsetsMake(12, 10, 12, 10);
    self.logView.layer.cornerRadius = 10;
    self.logView.layer.borderWidth = 1;
    self.logView.layer.borderColor = [UIColor colorWithWhite:0.20 alpha:1.0].CGColor;
    self.logView.alwaysBounceVertical = YES;

    UIStackView *buttonRow = [[UIStackView alloc] initWithArrangedSubviews:
                              @[self.runButton, self.clipboardButton, clearButton]];
    buttonRow.axis = UILayoutConstraintAxisHorizontal;
    buttonRow.spacing = 8;
    buttonRow.distribution = UIStackViewDistributionFillEqually;

    UIStackView *postButtonRow = [[UIStackView alloc] initWithArrangedSubviews:
                                  @[self.inspectButton, self.unsandboxButton,
                                    self.restoreButton]];
    postButtonRow.axis = UILayoutConstraintAxisHorizontal;
    postButtonRow.spacing = 8;
    postButtonRow.distribution = UIStackViewDistributionFillEqually;
    [self setPostButtonsEnabled:NO];

    UIStackView *statusRow = [[UIStackView alloc] initWithArrangedSubviews:
                              @[self.activityIndicator, self.statusLabel]];
    statusRow.axis = UILayoutConstraintAxisHorizontal;
    statusRow.spacing = 8;
    statusRow.alignment = UIStackViewAlignmentCenter;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:
                          @[titleLabel, subtitleLabel, self.exploitSelector,
                            buttonRow, postButtonRow, statusRow, self.logView]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 10;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:14],
        [stack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-14],
        [stack.topAnchor constraintEqualToAnchor:safe.topAnchor constant:12],
        [stack.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-12],
        [self.logView.heightAnchor constraintGreaterThanOrEqualToConstant:220],
    ]];

    [self startLogCapture];
    [self appendLog:@"SwordLab started\n"];
    [self appendLog:[NSString stringWithFormat:@"Device: %@\n", self.deviceDescription]];
    [self appendLog:[NSString stringWithFormat:@"System: %@ %@\n",
                     UIDevice.currentDevice.systemName,
                     UIDevice.currentDevice.systemVersion]];
    [self appendLog:@"Select a module and press Run Exploit. Keep the device "
                     "connected to power; a failed race can reboot it.\n"];

    NSError *varError = nil;
    NSArray *varItems = [NSFileManager.defaultManager
        contentsOfDirectoryAtPath:@"/var" error:&varError];
    [self appendLog:[NSString stringWithFormat:
        @"Startup: uid=%u gid=%u; /var %@\n",
        getuid(), getgid(),
        varItems ? [NSString stringWithFormat:@"readable (%lu entries)",
                    (unsigned long)varItems.count]
                 : [NSString stringWithFormat:@"denied (%@)",
                    varError.localizedDescription ?: @"unknown error"]]];
}

- (UIButton *)buttonWithTitle:(NSString *)title action:(SEL)action
{
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:title forState:UIControlStateNormal];
    [button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    button.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    button.backgroundColor = [UIColor colorWithRed:0.18 green:0.38 blue:0.80 alpha:1.0];
    button.layer.cornerRadius = 8;
    [button.heightAnchor constraintEqualToConstant:42].active = YES;
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (NSString *)deviceDescription
{
    struct utsname info;
    if (uname(&info) == 0) {
        return [NSString stringWithFormat:@"%s (machine %s)",
                info.nodename, info.machine];
    }
    return UIDevice.currentDevice.model;
}

- (void)appendLog:(NSString *)text
{
    if (text.length == 0) {
        return;
    }
    @synchronized (self.pendingLog) {
        [self.pendingLog appendString:text];
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *chunk;
        @synchronized (self.pendingLog) {
            chunk = [self.pendingLog copy];
            [self.pendingLog setString:@""];
        }
        if (chunk.length == 0 || !self.logView) {
            return;
        }
        self.logView.text = [self.logView.text stringByAppendingString:chunk];
        if (self.logView.text.length > 0) {
            NSRange bottom = NSMakeRange(self.logView.text.length - 1, 1);
            [self.logView scrollRangeToVisible:bottom];
        }
    });
}

- (void)startLogCapture
{
    if (self.logCaptureStarted) {
        return;
    }
    self.logCaptureStarted = YES;

    int descriptors[2];
    if (pipe(descriptors) != 0) {
        return;
    }
    dup2(descriptors[1], STDOUT_FILENO);
    dup2(descriptors[1], STDERR_FILENO);
    close(descriptors[1]);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    int readFD = descriptors[0];
    dispatch_queue_t queue = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
    dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,
                                                       (uintptr_t)readFD,
                                                       0,
                                                       queue);
    self.logSource = source;
    dispatch_source_set_event_handler(source, ^{
        char buffer[4096];
        ssize_t count = read(readFD, buffer, sizeof(buffer));
        if (count > 0) {
            NSString *text = [[NSString alloc]
                initWithBytes:buffer length:(NSUInteger)count
                     encoding:NSUTF8StringEncoding];
            if (!text) {
                text = [[NSString alloc]
                    initWithBytes:buffer length:(NSUInteger)count
                         encoding:NSISOLatin1StringEncoding];
            }
            [self appendLog:text ?: @""];
        }
    });
    dispatch_source_set_cancel_handler(source, ^{
        close(readFD);
    });
    dispatch_resume(source);
}

- (void)runTapped
{
    if (self.hasRun) {
        return;
    }
    self.hasRun = YES;
    self.runButton.enabled = NO;
    self.exploitSelector.enabled = NO;
    self.runButton.alpha = 0.5;
    [self.activityIndicator startAnimating];

    BOOL useDarkSword = self.exploitSelector.selectedSegmentIndex == 0;
    NSString *moduleName = useDarkSword ? @"DarkSword" : @"ClearSword";
    self.statusLabel.text = [NSString stringWithFormat:@"Running %@…", moduleName];
    [self appendLog:[NSString stringWithFormat:@"\n=== Starting %@ ===\n", moduleName]];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int result = [self runExploitNamed:moduleName];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self.activityIndicator stopAnimating];
            self.statusLabel.text = result == 0
                ? @"KRW verification passed — post actions available"
                : [NSString stringWithFormat:@"Failed (%d) — see log", result];
            self.runButton.enabled = NO;
            [self setPostButtonsEnabled:result == 0];
        });
    });
}

- (int)runExploitNamed:(NSString *)moduleName
{
    struct utsname info;
    if (uname(&info) == 0) {
        int modelNumber = 0;
        if (sscanf(info.machine, "iPhone%d,", &modelNumber) == 1 && modelNumber >= 17) {
            fprintf(stderr, "[sword] %s uses the A18+ path. The native DarkSword "
                            "pe_v2 and ClearSword A18 implementations are not "
                            "present in the upstream snapshots.\n", info.machine);
            return 100;
        }
    }

    NSString *frameworksPath = [NSBundle.mainBundle.bundlePath
        stringByAppendingPathComponent:@"Frameworks"];
    NSString *frameworkPath = [[frameworksPath
        stringByAppendingPathComponent:[moduleName stringByAppendingString:@".framework"]]
        stringByAppendingPathComponent:moduleName];

    fprintf(stderr, "[sword] Loading %s\n", frameworkPath.UTF8String);
    void *handle = dlopen(frameworkPath.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char *error = dlerror();
        fprintf(stderr, "[sword] dlopen failed: %s\n", error ?: "unknown error");
        return 101;
    }
    self.activeModuleHandle = handle;

    exploit_init_fn exploit_init = (exploit_init_fn)dlsym(handle, "sword_run_exploit");
    if (!exploit_init) {
        fprintf(stderr, "[sword] sword_run_exploit symbol not found\n");
        return 102;
    }

    fprintf(stderr, "[sword] Calling sword_run_exploit(\"default\")\n");
    int result = exploit_init("default");
    fprintf(stderr, "[sword] exploit_init returned %d\n", result);
    if (result != 0) {
        return 200 + (result & 0x7f);
    }

    sword_kernel_info_fn kernelInfo =
        (sword_kernel_info_fn)dlsym(handle, "sword_get_kernel_info");
    sword_read_kernel_fn readKernel =
        (sword_read_kernel_fn)dlsym(handle, "sword_read_kernel");
    if (!kernelInfo || !readKernel) {
        fprintf(stderr, "[sword] verification exports not found\n");
        return 201;
    }

    uint64_t kernelBase = 0, kernelSlide = 0;
    if (kernelInfo(&kernelBase, &kernelSlide) != 0 || kernelBase == 0) {
        fprintf(stderr, "[sword] kernel base unavailable\n");
        return 202;
    }
    fprintf(stderr, "[sword] kernel_base  = %#llx\n", kernelBase);
    fprintf(stderr, "[sword] kernel_slide = %#llx\n", kernelSlide);

    uint64_t magic = 0;
    int readResult = readKernel(kernelBase, &magic, sizeof(magic));
    fprintf(stderr, "[sword] kernel magic  = %#llx (read result %d)\n",
            magic, readResult);
    if (readResult != 0 || (uint32_t)magic != 0xfeedfacf) {
        fprintf(stderr, "[sword] KRW verification failed\n");
        return 203;
    }

    fprintf(stderr, "[sword] KRW verification succeeded\n");
    return 0;
}

- (void)setPostButtonsEnabled:(BOOL)enabled
{
    for (UIButton *button in @[self.inspectButton, self.unsandboxButton,
                               self.restoreButton]) {
        button.enabled = enabled;
        button.alpha = enabled ? 1.0 : 0.4;
    }
}

- (void)inspectTapped
{
    [self runPostActionNamed:@"Inspect self" symbol:"sword_post_inspect_self"];
}

- (void)unsandboxTapped
{
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:
        @"Self-only credential test"
        message:@"This writes only this app's ucred and MAC label after KRW. "
                 "On A12+ it is refused unless a target-specific PPL/SPTM "
                 "backend is active. A bad offset or write can panic the "
                 "device. Continue?"
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel"
                                              style:UIAlertActionStyleCancel
                                            handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Run"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(__unused UIAlertAction *action) {
        [self runPostActionNamed:@"Unsandbox self"
                          symbol:"sword_post_unsandbox_self"];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)restoreTapped
{
    [self runPostActionNamed:@"Restore self"
                      symbol:"sword_post_restore_self"];
}

- (void)runPostActionNamed:(NSString *)name symbol:(const char *)symbol
{
    if (self.postBusy || !self.activeModuleHandle) {
        return;
    }
    sword_post_report_fn action =
        (sword_post_report_fn)dlsym(self.activeModuleHandle, symbol);
    if (!action) {
        [self appendLog:[NSString stringWithFormat:
            @"[sword] post-KRW export %s not found\n", symbol]];
        return;
    }

    self.postBusy = YES;
    [self setPostButtonsEnabled:NO];
    self.statusLabel.text = [NSString stringWithFormat:@"%@…", name];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char report[4096] = {0};
        int result = action(report, sizeof(report));
        size_t reportLength = strnlen(report, sizeof(report));
        NSString *reportText = [[NSString alloc]
            initWithBytes:report length:reportLength
                 encoding:NSUTF8StringEncoding];
        if (!reportText) {
            reportText = [[NSString alloc]
                initWithBytes:report length:reportLength
                     encoding:NSISOLatin1StringEncoding];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.postBusy = NO;
            [self setPostButtonsEnabled:YES];
            self.statusLabel.text = [NSString stringWithFormat:
                @"%@ finished (%d)", name, result];
            [self appendLog:[NSString stringWithFormat:
                @"\n=== %@ (result %d) ===\n%@\n",
                name, result, reportText ?: @""]];
        });
    });
}

- (void)copyTapped
{
    UIPasteboard.generalPasteboard.string = self.logView.text ?: @"";
    self.statusLabel.text = @"Log copied to clipboard";
}

- (void)clearTapped
{
    self.logView.text = @"";
    @synchronized (self.pendingLog) {
        [self.pendingLog setString:@""];
    }
}

@end