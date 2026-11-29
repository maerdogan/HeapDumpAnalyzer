package org.springframework.batch.core;

public class JobExecution {
    private final JobInstance jobInstance;
    public JobExecution(JobInstance jobInstance) { this.jobInstance = jobInstance; }
    @Override public String toString() { return String.valueOf(jobInstance); }
}
