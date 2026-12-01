# davinci-pseudo-code
reference for davinci timetable app development for SPG subject
i've simplified the pseudocode:). and miss, feel free to test out my davinci app on <https://github.com/Gffxt/davinci-releases>



# Davinci Android App - Full Pseudocode

Pseudocode covering the main modules, data handling, security checks, file parsing, and screens in the Davinci Android timetable app.

---

## 1. Data Structures & App Settings

```text
RECORD Teacher
    id, code, firstName, lastName
    subjectsList
    fullName = firstName + " " + lastName

RECORD ClassGroup
    id, code, name, homeroomTeacherId

RECORD Room
    id, code, name, capacity

RECORD Subject
    id, code, name, colorHex

RECORD PeriodSlot
    number, startTime, endTime, isBreak

RECORD LessonTemplate
    id, subjectId, teacherId, classId, roomId, dayOfWeek, periodNumber, blockNumber

RECORD Substitution
    id, date, periodNumber
    originalTeacherId, replacementTeacherId
    classId, subjectId, roomId, info
    type    // substitution, cancelled, room_change, moved, supervision (experimental feture)

RECORD Holiday
    name, startDate, endDate

RECORD AcademicCalendar
    schoolYear, startDate, endDate, holidaysList

RECORD Conference
    id, title, date, startTime, endTime, room, attendeesList

RECORD TimetableFile
    name, schoolName, schoolYear
    teachers, classes, rooms, subjects, periods
    lessonTemplates, substitutions, calendar, conferences

RECORD TimetableEvent
    id, date, startTime, endTime
    subject, lecturer, room, note, exceptionText
    classId, className, hasOverlap

RECORD RichTimetable
    sourceFilename, revisionCode, planningStart, planningEnd
    classesList, exceptionsList
    eventsByClass   
```

```text
MODULE AppSettings
   
    themeMode           = loadSetting("theme_mode", default = SYSTEM)        // SYSTEM, LIGHT, DARK_AMOLED
    compactView         = loadSetting("compact_view", default = false)
    showWeekends        = loadSetting("show_weekends", default = false)
    showBlockNumbers    = loadSetting("show_block_numbers", default = true)
    showTeacherFullName = loadSetting("teacher_full_name", default = true)
    highContrast        = loadSetting("high_contrast", default = false)
    savedClassId        = loadSetting("saved_class_id", default = "")
    savedClassName      = loadSetting("saved_class_name", default = "")
    savedFileName       = loadSetting("saved_file_name", default = "")
    iconMode            = loadSetting("icon_mode", default = AUTO_TIME)      // AUTO_TIME, DAY_WHITE, NIGHT_BLACK
    refreshRateMode     = loadSetting("refresh_rate_mode", default = AUTO)   // AUTO, 120Hz, 90Hz, 60Hz, SYSTEM

    FUNCTION updateSetting(key, value)
        update in-memory state
        save (key, value) to SharedPreferences
    END FUNCTION
END MODULE
```

---

## 2. App Startup & Main Activity Flow

```text
PROCEDURE App_OnCreate()
    repository = new TimetableRepository()
    settings = new AppSettings(context)
    CALL DynamicIconManager.scheduleNextSwitch(context, settings.iconMode)
END PROCEDURE

PROCEDURE MainActivity_OnCreate(intent)
    // Match screen refresh rate to user preference (for UX)
    CALL DisplayRefreshRateManager.apply(activity, settings.refreshRateMode)

    // Prevent overlay tapjacking on Android 12+ (known cve patch by VT06_veto_worm-recontool author:Gffxt)
    IF androidVersion >= 12 THEN
        window.setHideOverlayWindows(true)
    END IF

    // Check if the app was opened by tapping a .dav or .davz file (davz is more light, but this app already prevent the ram BOMB while decompile)
    IF intent.action == ACTION_VIEW AND intent.data != null THEN
        pendingIntentUri = intent.data
    END IF

    // Step 1: Check app integrity before showing anything else (signature verification serverside verify: prevent modification)
    integrity = CALL verifyAppIntegrity(context)
    IF integrity.isValid == false THEN
        DISPLAY "Unofficial Build Detected" screen with reason
        EXIT
    END IF

    // Step 2: Show cold-start splash screen
    DISPLAY SplashScreen(stage = LAUNCH)
    WAIT until splash finishes

    // Step 3: Require Google Sign-In
    currentUser = FirebaseAuth.getCurrentUser()
    WHILE currentUser == null DO
        DISPLAY LoginScreen()
        WAIT for user to tap "Sign in with Google"
        suppressIconSwitchOnStop = true
        result = CALL startGoogleSignIn()

        IF result.success == true THEN
            currentUser = result.user
            CALL bindUserTelemetry(currentUser.uid)
            DISPLAY SplashScreen(stage = POST_SIGN_IN, name = currentUser.displayName)
            WAIT until splash finishes
        ELSE
            DISPLAY result.errorMessage
        END IF
    END WHILE

    // Step 4: Load main app shell and background checks
    START IN BACKGROUND: checkForAppUpdate()
    START IN BACKGROUND: restoreLastSavedTimetable()

    IF pendingIntentUri != null THEN
        IF repository.isFileLoaded == true THEN
            ASK user "Replace current timetable?"
            IF confirmed THEN
                CALL handleFileUpload(pendingIntentUri)
            END IF
        ELSE
            CALL handleFileUpload(pendingIntentUri)
        END IF
    END IF

    DISPLAY NavigationDrawer + TopAppBar + ActiveScreen
END PROCEDURE

PROCEDURE MainActivity_OnStop()
    // Skip icon switch if leaving temporarily for file picker, login, or installer
    IF suppressIconSwitchOnStop == true THEN
        suppressIconSwitchOnStop = false
    ELSE
        CALL DynamicIconManager.applyIcon(context, settings.iconMode)
        CALL DynamicIconManager.scheduleNextSwitch(context, settings.iconMode)
    END IF
END PROCEDURE
```

---

## 3. Anti-Tamper & Integrity Checks

### Kotlin Side

```text
FUNCTION verifyAppIntegrity(context)
    IF context.packageName != "com.stueber.davinci3look" THEN
        RETURN Invalid("Package name has been modified")
    END IF

    IF app has DEBUGGABLE flag set THEN
        RETURN Invalid("Debuggable build detected")
    END IF

    IF applicationClassName != "com.stueber.davinci3look.DaVinciApp" THEN
        RETURN Invalid("Unexpected Application wrapper detected")
    END IF

    // Run native C++ check to bypass any Java-level hooking
    nativeResult = CALL NativeGuard.verifyNative(context.packageName)
    IF nativeResult != EXPECTED_OK_TOKEN THEN
        RETURN Invalid("Native integrity check failed")
    END IF

    // Verify APK signing certificate against expected SHA-256 hash
    expectedHash = unmaskBytes(MASKED_CERT_SHA256, XOR_KEY)
    certs = getApkSigningCertificates(context)

    FOR EACH cert IN certs DO
        IF constantTimeCompare(SHA256(cert), expectedHash) == true THEN
            RETURN Valid
        END IF
    END FOR

    RETURN Invalid("Signing certificate does not match official release")
END FUNCTION
```

### Native C++ Side (`libdavinci_guard.so`)

```text
FUNCTION verifyNative(expectedPkg)
    // 1. Read /proc/self/maps directly with POSIX calls
    mapsText = readFilePosix("/proc/self/maps", maxSize = 2MB)
    apkPath = ""

    FOR EACH line IN mapsText DO
        IF line contains any hooking tool ("frida-agent", "frida-gadget", "xposed", "lsposed", "libsubstrate", "binmt") THEN
            RETURN ERROR_HOOK_DETECTED
        END IF

        IF apkPath == "" AND line contains expectedPkg AND line ends with "base.apk" THEN
            apkPath = extractPathFromLine(line)
        END IF
    END FOR

    IF apkPath == "" THEN
        RETURN ERROR_APK_NOT_FOUND
    END IF

    // 2. Read the APK Signing Block (v2 / v3 / v3.1) directly from disk
    fileTail = readLastBytesPosix(apkPath, 65KB)
    eocdOffset = findZipEndOfCentralDirectory(fileTail)
    centralDirOffset = readUInt32LE(fileTail, eocdOffset + 16)

    footer = readBytesPosix(apkPath, offset = centralDirOffset - 24, length = 24)
    IF footer does not end with "APK Sig Block 42" THEN
        RETURN ERROR_NO_SIG_BLOCK
    END IF

    blockSize = readUInt64LE(footer, 0)
    sigBlock = readBytesPosix(apkPath, offset = centralDirOffset - blockSize - 8, length = blockSize + 8)

    FOR EACH (blockId, blockData) IN sigBlock DO
        IF blockId is v2, v3, or v3.1 signature scheme THEN
            FOR EACH cert IN extractCertificates(blockData) DO
                IF constantTimeCompare(computeSHA256(cert), unmaskExpectedCert()) == true THEN
                    RETURN EXPECTED_OK_TOKEN
                END IF
            END FOR
        END IF
    END FOR

    RETURN ERROR_CERT_MISMATCH
END FUNCTION
```

---

## 4. Google Sign-In & Splash Screens

```text
FUNCTION handleGoogleSignInResult(intentData)
    TRY
        account = GoogleSignIn.getAccountFromIntent(intentData)
        IF account.idToken is empty THEN
            RETURN Error("No valid ID token returned")
        END IF

        credential = GoogleAuthProvider.getCredential(account.idToken)
        user = FirebaseAuth.signInWithCredential(credential)

        FirebaseAnalytics.setUserId(user.uid)
        FirebaseCrashlytics.setUserId(user.uid)
        RETURN Success(user)
    CATCH ApiException e
        IF e.code == 10 THEN RETURN Error("App signature check failed (Error 10)")
        IF e.code == 12501 THEN RETURN Error("Sign-in cancelled")
        IF e.code == 7 THEN RETURN Error("Network error")
        RETURN Error("Google Sign-In failed")
    END TRY
END FUNCTION

PROCEDURE signOut()
    FirebaseAuth.signOut()
    FirebaseAnalytics.setUserId(null)
    FirebaseCrashlytics.setUserId("")
    GoogleSignInClient.signOut()
END PROCEDURE

PROCEDURE showSplashScreen(stage, displayName)
    ANIMATE logo scale from 0.76 to 1.0 and fade in content
    IF stage == POST_SIGN_IN THEN
        duration = 1350 ms
        DISPLAY "Welcome back, " + firstWord(displayName)
    ELSE
        duration = 1150 ms
        DISPLAY "Davinci - GMI Timetable Companion"
    END IF
    WAIT duration
    PROCEED to next screen
END PROCEDURE
```

---

## 5. In-App Update Flow

```text
PROCEDURE checkForAppUpdate()
    installedVersion = getInstalledVersionCode()
    remoteConfig = FirebaseRemoteConfig.fetchAndActivate(minInterval = 300 seconds)

    IF remoteConfig.latest_version_code <= installedVersion THEN
        deleteFolder(cacheDir + "/updates")
        RETURN
    END IF

    downloadUrl = remoteConfig.update_download_url
    IF downloadUrl does NOT start with a trusted release domain THEN
        downloadUrl = DEFAULT_RELEASES_PAGE
    END IF

    SHOW UpdateDialog(
        version = remoteConfig.latest_version_name,
        changelog = remoteConfig.update_changelog,
        mandatory = remoteConfig.force_update
    )

    ON user clicks "Update Now":
        IF androidVersion >= 8 AND app cannot request package installs THEN
            OPEN Android "Install unknown apps" permission screen
            RETURN
        END IF

        IF downloadUrl does NOT end with ".apk" THEN
            OPEN downloadUrl in browser
            RETURN
        END IF

        IF remoteConfig.update_apk_sha256 is not a valid 64-char hex string THEN
            DISPLAY "Missing or invalid update checksum"
            RETURN
        END IF

        // Download APK while checking redirects and enforcing 50MB max size
        connection = openHttpsFollowingTrustedRedirects(downloadUrl, maxRedirects = 5)
        apkFile = cacheDir + "/updates/davinci-update.apk"
        sha256 = new SHA256Hasher()
        totalDownloaded = 0

        WHILE chunk = connection.read(16KB) is not empty DO
            totalDownloaded = totalDownloaded + chunk.size
            IF totalDownloaded > 50MB THEN
                DELETE apkFile
                DISPLAY "Update file too large"
                RETURN
            END IF
            WRITE chunk to apkFile
            sha256.update(chunk)
            UPDATE progress bar
        END WHILE

        IF sha256.hex() != remoteConfig.update_apk_sha256 THEN
            DELETE apkFile
            DISPLAY "Checksum mismatch - install blocked"
            RETURN
        END IF

        contentUri = FileProvider.getUriForFile(apkFile)
        START Android PackageInstaller with contentUri
END PROCEDURE
```

---

## 6. File Upload, Local Persistence & Cloud Sync

```text
FUNCTION readBoundedBytes(inputStream, maxBytes)
    buffer = empty byte list
    total = 0
    WHILE chunk = inputStream.read(8KB) is not empty DO
        total = total + chunk.size
        IF total > maxBytes THEN
            THROW SecurityException("File exceeds maximum allowed size")
        END IF
        APPEND chunk to buffer
    END WHILE
    RETURN buffer
END FUNCTION

PROCEDURE handleFileUpload(uri)
    // Block attempts to load files from the app's own private directory
    IF uri.scheme == "file" AND uri.path is inside appPrivateDataDir THEN
        SHOW Toast("Blocked unsafe file URI")
        RETURN
    END IF

    SHOW loading overlay
    fileName = sanitizeFileName(getDisplayName(uri), fallback = "timetable.dav")
    rawBytes = readBoundedBytes(openInputStream(uri), maxBytes = 25MB)

    result = CALL parseTimetableStream(rawBytes, fileName)
    IF result.success == true THEN
        WRITE rawBytes to internalFilesDir + "/user_uploaded_timetable.bin"
        settings.updateSetting("saved_file_name", fileName)
        repository.commitLoadedData(result.richTimetable, result.planFile, fileName)

        IF settings.savedClassId exists in result.planFile.classes THEN
            repository.navigateToTimetable(KLASSENPLAN, settings.savedClassId)
            GO TO TimetableScreen
        ELSE
            GO TO WelcomeScreen
        END IF
    ELSE
        SHOW Toast("Load error: " + result.error)
    END IF
    HIDE loading overlay
END PROCEDURE

PROCEDURE syncOfficialCloudTimetable()
    IF FirebaseAuth.getCurrentUser() == null THEN
        SHOW Toast("Please sign in with Google first")
        RETURN
    END IF

    SHOW loading overlay
    doc = Firestore.collection("official_timetables").document("latest").get()

    IF doc does not exist OR doc.payloadBase64 is empty THEN
        SHOW Toast("No official timetable available")
        HIDE loading overlay
        RETURN
    END IF

    IF length(doc.payloadBase64) > 1,400,000 THEN
        SHOW Toast("Cloud file exceeds size limit")
        HIDE loading overlay
        RETURN
    END IF

    rawBytes = Base64.decode(doc.payloadBase64)
    fileName = sanitizeFileName(doc.fileName, fallback = "GMI_Official_Timetable.davz")
    result = CALL parseTimetableStream(rawBytes, fileName)

    IF result.success == true THEN
        WRITE rawBytes to internalFilesDir + "/user_uploaded_timetable.bin"
        settings.updateSetting("saved_file_name", fileName)
        repository.commitLoadedData(result.richTimetable, result.planFile, fileName)
        SHOW Toast("Official timetable synced")
    ELSE
        SHOW Toast("Failed to decode cloud timetable")
    END IF
    HIDE loading overlay
END PROCEDURE

PROCEDURE restoreLastSavedTimetable()
    cachedFile = internalFilesDir + "/user_uploaded_timetable.bin"
    IF repository.isFileLoaded == false AND cachedFile exists AND cachedFile.size > 0 THEN
        result = CALL parseTimetableStream(readBytes(cachedFile), settings.savedFileName)
        IF result.success == true THEN
            repository.commitLoadedData(result.richTimetable, result.planFile, settings.savedFileName)
            IF settings.savedClassId exists in result.planFile.classes THEN
                repository.navigateToTimetable(KLASSENPLAN, settings.savedClassId)
            END IF
        ELSE
            DELETE cachedFile
            settings.updateSetting("saved_file_name", "")
        END IF
    END IF
END PROCEDURE
```

---

## 7. Timetable Parsing Engine

### Format Detection

```text
FUNCTION parseTimetableStream(rawBytes, fileName)
    bytes = rawBytes

    // Decompress if GZIP (.davz or .gz)
    IF startsWithGzipMagic(bytes) OR fileName ends with ".davz" OR ".gz" THEN
        bytes = gunzipBounded(bytes, maxBytes = 64MB)
    END IF

    // Check binary daVinci V30 header: [0x03, 'V', '3', '0']
    IF startsWithDavV30Magic(bytes) OR fileName ends with ".dav" THEN
        RETURN parseBinaryDavV30(bytes, fileName)
    ELSE IF looksLikeJson(bytes) THEN
        IF first4KB(bytes) contains "manifest" OR "datasets" THEN
            RETURN parseRichJsonStream(bytes)
        ELSE
            planFile = parseLegacyJson(bytes)
            richTimetable = buildRichFromLegacy(planFile, fileName)
            RETURN (richTimetable, planFile)
        END IF
    END IF

    RETURN Error("Unsupported timetable format")
END FUNCTION
```

### Binary `.DAV` (V30) Parser

```text
FUNCTION parseBinaryDavV30(data, fileName)
    IF data.length < 0x120 THEN
        THROW "Invalid .dav file"
    END IF

    // 1. Read header info
    schoolName     = decodeCaesarShiftMinus3(data, from 0x34 to 0x62)
    planName       = readCleanString(data, from 0xFB to 0x118) or fileName
    planningStart  = readDelphiDate(data, offset 0x69)
    planningEnd    = readDelphiDate(data, offset 0x71)
    firstMonday    = previousOrSameMonday(planningStart)
    periodDuration = readInt32LE(data, offset 0x90)   // default 60 mins if out of range
    periods        = readPeriodStartTimes(data, offset 0x11B, periodDuration)

    // 2. Extract holidays (0x500 to 0xB00)
    holidays = extractHolidays(data)
    holidayDateSet = expandDateRanges(holidays, maxDaysPerHoliday = 366, maxTotal = 2000)

    // 3. Extract entity lookup table (0x0800 to 0x50000): ID -> Name
    entityMap = extractEntityTable(data)

    // 4. Scan lesson records from 0x40000 to end of file
    eventsByClass = empty map
    pos = 0x40000

    WHILE pos < data.length - 30 DO
        idx = findNextBytes(data, LESSON_MARKER, start = pos)
        IF idx == -1 THEN BREAK
        pos = idx + 1

        recordStart = idx + LESSON_MARKER.length
        IF data[recordStart + 20] != 0x02 THEN CONTINUE
        numSlots = data[recordStart + 21]

        // Read linked entity IDs
        lessonId, blockId, classId, teacherId, roomId = readFiveUInt32LE(data, recordStart)

        // Search backwards for pre-lesson anchor to get subject, lecturer, room, and notes
        subject, lecturer, room, note = parsePreLessonAnchor(data, idx, entityMap)

        // Read 42-byte time slots (day 1..7, period 1..14)
        slots = readSlots(data, recordStart + 22, numSlots)

        // Read 64-bit inverted week bitmask (0-bit means lesson runs that week)
        weekMask = readUInt64LE(data, offsetAfterSlots)

        FOR weekIndex = 0 TO 63 DO
            IF bit weekIndex of weekMask == 0 THEN
                FOR EACH slot IN slots DO
                    eventDate = firstMonday + (weekIndex * 7) + (slot.day - 1)
                    IF eventDate NOT IN holidayDateSet THEN
                        startTime, endTime = getPeriodTimes(slot.period, periods, periodDuration)
                        event = TimetableEvent(eventDate, startTime, endTime, subject, lecturer, room, note, classId)
                        APPEND event to eventsByClass[classId]
                    END IF
                END FOR
            END IF
        END FOR
    END WHILE

    richTimetable = buildRichTimetable(fileName, planningStart, planningEnd, eventsByClass, holidays)
    planFile = buildPlanFileSummary(schoolName, planName, entityMap, periods, holidays, eventsByClass)
    RETURN (richTimetable, planFile)
END FUNCTION
```

### Streaming Rich JSON Parser

```text
FUNCTION parseRichJsonStream(inputStream)
    reader = openStreamingJsonReader(inputStream)
    totalEvents = 0

    WHILE reader has next field DO
        IF field == "manifest" THEN
            READ sourceFilename, revisionCode, planningStart, planningEnd
            READ classes (stop and error if > 1000 classes)
            READ exceptions (cap at 2000 exceptions)
        ELSE IF field == "datasets" THEN
            FOR EACH classId IN datasets DO
                READ className
                FOR EACH eventObj IN events DO
                    IF totalEvents >= 250000 THEN
                        THROW SecurityException("Too many timetable events")
                    END IF
                    APPEND parsedEvent to eventsByClass[classId]
                    totalEvents = totalEvents + 1
                END FOR
            END FOR
        ELSE
            SKIP unknown field
        END IF
    END WHILE

    RETURN (richTimetable, synthesizedPlanFile)
END FUNCTION
```

---

## 8. Timetable Query Engine

```text
FUNCTION getEventsForPlan(planType, selectedId, weekStart, includeWeekends)
    allEvents = flatten(richTimetable.eventsByClass)

    // 1. Filter events based on selected plan type
    IF planType == KLASSENPLAN THEN
        IF selectedId == "__ALL__" THEN
            filtered = allEvents
        ELSE
            filtered = events where classId == selectedId OR className matches class.name
        END IF
    ELSE IF planType == LEHRERPLAN THEN
        IF selectedId == "__ALL__" THEN
            filtered = events where lecturer is not empty
        ELSE
            filtered = events where lecturer matches teacher.fullName OR teacher.code
        END IF
    ELSE IF planType == RAUMPLAN THEN
        IF selectedId == "__ALL__" THEN
            filtered = events where room is not empty
        ELSE
            filtered = events where room matches room.name OR room.code
        END IF
    ELSE IF planType == FACHPLAN THEN
        IF selectedId == "__ALL__" THEN
            filtered = events where subject is not empty
        ELSE
            filtered = events where subject matches subject.name OR starts with subject.code
        END IF
    END IF

    daysToShow = 7 IF includeWeekends ELSE 5
    weekEnd = weekStart + (daysToShow - 1) days

    // 2. If dated rich timetable is loaded, only return actual events in this week
    IF richTimetable != null AND richTimetable.eventsByClass is not empty THEN
        RETURN filtered
            where event.date is between weekStart and weekEnd
            sorted by (date, startTime)
    END IF

    // 3. Fallback for undated legacy JSON templates
    results = empty list
    FOR dayOffset = 0 TO daysToShow - 1 DO
        dayDate = weekStart + dayOffset days
        IF dayDate < calendar.startDate OR dayDate > calendar.endDate THEN CONTINUE
        IF getHolidayForDate(dayDate) != null THEN CONTINUE

        FOR EACH template IN getMatchingTemplates(planType, selectedId, dayDate.dayOfWeek) DO
            APPEND buildEventFromTemplate(template, dayDate) to results
        END FOR
    END FOR

    RETURN results sorted by (date, startTime)
END FUNCTION
```

---

## 9. Display Refresh Rate & Dynamic App Icon

```text
MODULE DisplayRefreshRateManager
    FUNCTION apply(activity, mode)
        supportedModes = getDisplayModesAtCurrentResolution(activity)
        IF supportedModes is empty OR mode == SYSTEM THEN
            setWindowPreferredRefreshRate(0)   // let Android manage it
            RETURN
        END IF

        sort supportedModes descending by refreshRate
        IF mode == AUTO THEN
            chosen = supportedModes[0]         // highest available Hz
        ELSE
            // Pick closest mode at or below target (+2Hz tolerance for 59.94 / 119.88)
            candidates = modes where refreshRate <= mode.targetHz + 2
            IF candidates is not empty THEN
                chosen = mode in candidates closest to mode.targetHz
            ELSE
                chosen = lowest available mode
            END IF
        END IF

        window.preferredDisplayModeId = chosen.modeId
        window.preferredRefreshRate = chosen.refreshRate
    END FUNCTION
END MODULE

MODULE DynamicIconManager
    FUNCTION shouldUseNightIcon(mode, currentTime)
        IF mode == DAY_WHITE THEN RETURN false
        IF mode == NIGHT_BLACK THEN RETURN true
        // AUTO_TIME: Night icon from 19:00 to 05:59, Day icon from 06:00 to 18:59
        RETURN (currentTime.hour < 6 OR currentTime.hour >= 19)
    END FUNCTION

    PROCEDURE applyIcon(context, mode)
        useNight = shouldUseNightIcon(mode, now())
        aliasToEnable  = NIGHT_ALIAS IF useNight ELSE DAY_ALIAS
        aliasToDisable = DAY_ALIAS   IF useNight ELSE NIGHT_ALIAS

        IF aliasToEnable is already active THEN RETURN

        // Enable the new alias first so the launcher icon does not vanish
        PackageManager.enableComponent(aliasToEnable, DONT_KILL_APP)
        PackageManager.disableComponent(aliasToDisable, DONT_KILL_APP)
    END PROCEDURE

    PROCEDURE scheduleNextSwitch(context, mode)
        IF mode != AUTO_TIME THEN
            AlarmManager.cancel(iconUpdateIntent)
            RETURN
        END IF

        IF now().hour < 6 THEN nextTime = today at 06:00:05
        ELSE IF now().hour < 19 THEN nextTime = today at 19:00:05
        ELSE nextTime = tomorrow at 06:00:05

        AlarmManager.setAndAllowWhileIdle(nextTime, iconUpdateIntent)
    END PROCEDURE
END MODULE

ON BROADCAST IconUpdateReceiver(timeChanged, timezoneChanged, bootCompleted, or alarmTriggered):
    settings = new AppSettings(context)
    CALL DynamicIconManager.applyIcon(context, settings.iconMode)
    CALL DynamicIconManager.scheduleNextSwitch(context, settings.iconMode)
END BROADCAST
```

---

## 10. UI Screens & Navigation

```text
NAVIGATION DRAWER ROUTES:
    Welcome, Timetable, Substitution, TeacherDeployment,
    Calendar, ConferenceList, ClassTeacherList, Settings, About

SCREEN WelcomeScreen
    SHOW school name, academic year, loaded filename, total classes & lessons
    IF file is loaded AND no saved class matches yet THEN
        OPEN searchable ClassPickerDialog automatically
    END IF

    BUTTON "My Timetable"          -> open saved class in TimetableScreen (or prompt to pick one)
    BUTTON "Sync Official GMI"     -> CALL syncOfficialCloudTimetable()
    BUTTON "Upload .DAV / .DAVZ"   -> launch system file picker -> CALL handleFileUpload(uri)
    BUTTON "Select / Change Class" -> open ClassPickerDialog -> save choice to AppSettings
    QUICK LINKS                    -> navigate to Timetable, Substitution, Teachers, Calendar, Conferences
END SCREEN

SCREEN TimetableScreen
    STATE: planType (Class / Teacher / Room / Subject), selectedId, weekStart (Monday), isGridView

    IF repository has a cross-screen navigation target THEN
        apply target planType, selectedId, and weekStart
    END IF

    weekEvents = CALL repository.getEventsForPlan(planType, selectedId, weekStart, settings.showWeekends)
    weekHolidays = getHolidaysInRange(weekStart, weekEnd)

    SHOW plan type tabs, searchable entity picker, and week navigation bar (Prev / Date Picker / Next)
    ALLOW toggle between Card List View and Weekly Grid View
    ON tap lesson card -> SHOW LessonDetailDialog (subject, time, lecturer, room, class, notes)
END SCREEN

SCREEN SubstitutionScreen
    IF no timetable loaded THEN SHOW empty state with Upload button; RETURN
    FILTER substitutions for selectedDate by substitution type chip and search query
    SHOW date switcher and substitution cards
    ON tap card -> SHOW SubstitutionDetailDialog with option to jump to affected timetable
END SCREEN

SCREEN TeacherDeploymentScreen
    FILTER teachers by search text and "Active Only" toggle
    SHOW expandable list of teachers with their subjects and weekly teaching load
    ON tap "View Timetable" -> navigate to TimetableScreen(LEHRERPLAN, teacher.id)
END SCREEN

SCREEN CalendarScreen
    IF no timetable loaded THEN SHOW empty state with Upload button; RETURN
    SHOW monthly calendar grid with today and holiday dates highlighted
    SHOW list of school holidays (start date, end date, duration)
    ON tap calendar day -> jump to that week in TimetableScreen
    ON tap holiday      -> SHOW HolidayDetailDialog
END SCREEN

SCREEN ConferenceListScreen
    FILTER conferences by tab (All / Upcoming / Past) and search query (title, room, attendees)
    ON tap conference -> SHOW ConferenceDetailDialog
    ON tap "Share"    -> launch Android ACTION_SEND share sheet with formatted conference details
END SCREEN

SCREEN ClassTeacherListScreen
    FILTER classes by assignment tab (All / Assigned / Unassigned) and search query
    SHOW each class paired with its homeroom teacher
    ON tap class or teacher -> navigate directly to their timetable
END SCREEN

SCREEN SettingsScreen
    SHOW active timetable summary card and signed-in Google account card (with Sign Out button)
    ALLOW changing:
        - Theme (System / Light / AMOLED Dark)
        - Refresh Rate (Auto / 120Hz / 90Hz / 60Hz / System, filtered to hardware capabilities)
        - App Icon (Auto Day/Night / Morning White / Night Black)
        - Display toggles (Compact View, Show Weekends, Block Numbers, Full Teacher Names, High Contrast)
    DATA ACTIONS:
        - Open File -> launch file picker
        - Export JSON -> save current PlanDatei as JSON via CreateDocument
        - Clear Data -> confirm dialog -> delete cached file, clear filename, reset repository
END SCREEN

SCREEN AboutScreen
    SHOW app versionName, versionCode, packageId, and project info
    ACTIONS: Open GitHub Releases, Send Feedback Email, Share App Link, Copy Diagnostics
END SCREEN
```
