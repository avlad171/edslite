package com.sovworks.eds.android.helpers;

import android.content.Context;

import com.sovworks.eds.android.Logger;
import com.sovworks.eds.android.service.FileOpsService;
import com.sovworks.eds.android.settings.UserSettings;
import com.sovworks.eds.fs.Directory;
import com.sovworks.eds.fs.Path;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Wipes decrypted temporary copies left by a previous run of the app. They are normally removed
 * when their volume is closed, which doesn't happen if the process was killed, the app crashed or
 * the battery died.
 *
 * The temp folder is first renamed (fast, before anything in this process can use it) and the
 * renamed folder is wiped in the background, so copies made meanwhile are never touched. Dates
 * can't tell old and new copies apart: some copies keep the date of the original. A wipe that is
 * interrupted continues at the next start.
 */
public final class StaleTempFiles
{
	private static final String STALE_PREFIX = ".eds-temp-old-";

	/** Call once per process, from Application.onCreate. Never throws. */
	public static void wipeAtStartup(Context context)
	{
		final List<Path> stale;
		final boolean wipe;
		try
		{
			UserSettings settings = UserSettings.getSettings(context);
			wipe = settings.wipeTempFiles();
			stale = setAside(FileOpsService.getSecTempFolderLocation(settings.getWorkDir(), context).getCurrentPath());
		}
		catch (Throwable e)
		{
			Logger.log(e);
			return;
		}
		if(stale.isEmpty())
			return;
		Logger.debug("Wiping temporary files left by a previous run");
		Thread t = new Thread(() ->
		{
			for(Path p: stale)
				try
				{
					TempFilesMonitor.deleteRecWithWiping(p, wipe);
				}
				catch (Throwable e)
				{
					Logger.log(e); // tried again at the next start
				}
			Logger.debug("Finished wiping old temporary files");
		}, "stale-temp-wipe");
		t.setPriority(Thread.MIN_PRIORITY);
		t.start();
	}

	/** Renames the temp folder if it isn't empty; returns it and those left by interrupted wipes. */
	private static List<Path> setAside(Path temp) throws IOException
	{
		Path parent = temp.getParentPath();
		if(!isEmpty(temp))
			temp.getDirectory().rename(STALE_PREFIX + System.currentTimeMillis());
		List<Path> res = new ArrayList<>();
		try(Directory.Contents dc = parent.getDirectory().list())
		{
			for(Path p: dc)
				if(p.isDirectory() && p.getDirectory().getName().startsWith(STALE_PREFIX))
					res.add(p);
		}
		return res;
	}

	private static boolean isEmpty(Path dir) throws IOException
	{
		try(Directory.Contents dc = dir.getDirectory().list())
		{
			return !dc.iterator().hasNext();
		}
	}

	private StaleTempFiles() {}
}
